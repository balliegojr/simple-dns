//! Keeps the sockets of a service attached to the network interface of its scope, which may not
//! exist yet, or may be removed and created again
#![allow(unused)]

use std::{
    io::{self, ErrorKind},
    net::UdpSocket,
    time::{Duration, Instant},
};

use socket2::SockRef;

use crate::{
    backoff::{Backoff, MAX_RETRY_INTERVAL},
    socket_helper::{join_group, join_multicast, set_outgoing_interface},
    NetworkScope,
};

/// How often an attached interface is checked
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

pub(crate) enum Check {
    Unchanged,
    /// The interface is available after being missing or created again, so anything sent or
    /// received in the meantime may have been lost. The socket, if any, replaces the receiver
    Reattached(Option<UdpSocket>),
}

pub(crate) struct Attachment {
    scope: NetworkScope,
    attached: bool,
    has_joined: bool,
    /// Set while the interface is not available
    retry: Option<Backoff>,
    next_check: Instant,
}

impl Attachment {
    /// The first check is due at `now`
    pub fn new(scope: NetworkScope, now: Instant) -> Self {
        Self {
            scope,
            attached: false,
            has_joined: false,
            retry: None,
            next_check: now,
        }
    }

    /// Nothing must be sent while not attached, it could leave through another interface
    pub fn is_attached(&self) -> bool {
        self.attached
    }

    pub fn next_check(&self) -> Instant {
        self.next_check
    }

    /// Sets the outgoing interface of `sender` and joins the multicast group with `receiver`, if
    /// a check is due
    pub fn check(&mut self, sender: &SockRef, receiver: &SockRef, now: Instant) -> Check {
        if self.next_check > now {
            return Check::Unchanged;
        }

        match self.attach(sender, receiver) {
            Ok(new_membership) => {
                let was_missing = self.retry.take().is_some();
                // The membership is gone if the interface was created again between two checks
                let joined_again = new_membership && self.has_joined;
                self.attached = true;
                self.has_joined = true;
                self.next_check = now + CHECK_INTERVAL;

                if !was_missing && !joined_again {
                    return Check::Unchanged;
                }

                log::info!("Attached to the network interface");
                // A new socket doesn't keep the memberships of interfaces that are gone
                let replacement =
                    joined_again
                        .then(|| join_multicast(self.scope))
                        .and_then(|socket| {
                            socket
                                .inspect_err(|err| {
                                    log::error!("Failed to replace the socket {err}")
                                })
                                .ok()
                        });
                Check::Reattached(replacement)
            }
            Err(err) => {
                if self.retry.is_none() {
                    log::warn!("The network interface is not available: {err}");
                } else {
                    log::debug!("The network interface is not available: {err}");
                }

                let retry = self
                    .retry
                    .get_or_insert_with(|| Backoff::new(MAX_RETRY_INTERVAL, now));
                retry.advance(now);
                self.next_check = retry.deadline();
                self.attached = false;
                Check::Unchanged
            }
        }
    }

    /// Returns true if the group was not joined yet
    fn attach(&self, sender: &SockRef, receiver: &SockRef) -> io::Result<bool> {
        set_outgoing_interface(sender, self.scope)?;
        match join_group(receiver, self.scope) {
            Ok(()) => Ok(true),
            Err(err) if is_already_joined(&err) => Ok(false),
            Err(err) => Err(err),
        }
    }
}

fn is_already_joined(err: &io::Error) -> bool {
    // Windows may report a repeated join as an invalid argument
    err.kind() == ErrorKind::AddrInUse || (cfg!(windows) && err.kind() == ErrorKind::InvalidInput)
}
