//! A TCP proxy for tests whose open connections can be made to die silently.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub(crate) struct Proxy {
    pub addr: String,
    /// One per connection made so far.
    frozen: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
    /// See [`Proxy::freeze_on`].
    marker: Arc<Mutex<Option<String>>>,
}

impl Proxy {
    pub async fn start(upstream: &str) -> Proxy {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let frozen: Arc<Mutex<Vec<Arc<AtomicBool>>>> = Arc::default();
        let marker: Arc<Mutex<Option<String>>> = Arc::default();
        let (upstream, all, on) = (upstream.to_string(), frozen.clone(), marker.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = l.accept().await {
                let Ok(server) = TcpStream::connect(&upstream).await else {
                    continue;
                };
                let flag = Arc::new(AtomicBool::new(false));
                all.lock().unwrap().push(flag.clone());
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = server.into_split();
                let (f, on) = (flag.clone(), on.clone());
                tokio::spawn(async move {
                    let mut b = vec![0; 16 << 10];
                    while let Ok(n @ 1..) = cr.read(&mut b).await {
                        let sent = String::from_utf8_lossy(&b[..n]).into_owned();
                        if on
                            .lock()
                            .unwrap()
                            .take_if(|m| sent.contains(&**m))
                            .is_some()
                        {
                            f.store(true, Ordering::SeqCst);
                        }
                        if sw.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                tokio::spawn(async move {
                    let mut b = vec![0; 16 << 10];
                    while let Ok(n @ 1..) = sr.read(&mut b).await {
                        // Read and dropped: the server notices nothing.
                        if !flag.load(Ordering::SeqCst) && cw.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Proxy {
            addr,
            frozen,
            marker,
        }
    }

    /// From now on nothing the server sends on the connections open now
    /// reaches the client; they stay open, and new ones work.
    pub fn freeze(&self) {
        for f in self.frozen.lock().unwrap().iter() {
            f.store(true, Ordering::SeqCst);
        }
    }

    /// Freezes the connection on which the client next sends `text`, which
    /// still reaches the server.
    pub fn freeze_on(&self, text: &str) {
        *self.marker.lock().unwrap() = Some(text.into());
    }
}
