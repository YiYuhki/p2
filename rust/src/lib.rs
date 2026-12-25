//! secmail — a secure mail gateway. See the README.

pub mod arc;
pub mod authres;
pub mod cacerts;
pub mod config;
#[cfg(test)]
mod cputime;
pub mod dkim;
pub mod dlp;
pub mod dmarc;
pub mod dns;
pub mod dnsbl;
pub mod flags;
pub mod gateway;
pub mod greylist;
pub mod http;
pub mod httpclient;
pub mod internalapi;
pub mod janitor;
pub mod logging;
pub mod mailbox;
pub mod metrics;
pub mod mimeproc;
pub mod mimetree;
pub mod model;
pub mod notify;
pub mod outbound;
mod paramread;
pub mod portal;
pub mod processor;
pub mod queue;
pub mod ratelimit;
pub mod redisq;
pub mod service;
pub mod shutdown;
pub mod smtpclient;
pub mod spf;
pub mod startup;
pub mod storage;
pub mod store;
#[cfg(test)]
mod testproxy;
pub mod tls;
pub mod webhook;
