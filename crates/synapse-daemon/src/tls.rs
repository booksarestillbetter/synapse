//! TLS for the gRPC control plane and the HTTP server (`[tls]` in the config).
//!
//! Handshakes run in their own tasks with a time limit, so a slow or idle client can't hold up
//! anyone else. Each connection keeps its peer address, which the auth rate limiters use.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// ALPN for gRPC (HTTP/2 only).
pub const ALPN_GRPC: &[&[u8]] = &[b"h2"];
/// ALPN for the HTTP server (HTTP/1.1).
pub const ALPN_HTTP: &[&[u8]] = &[b"http/1.1"];

/// Reads the PEM certificate chain and key and builds a TLS acceptor.
pub fn acceptor(cert_file: &Path, key_file: &Path, alpn: &[&[u8]]) -> Result<TlsAcceptor, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
        .map_err(|e| format!("can't read TLS certificate {}: {e}", cert_file.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("can't read TLS certificate {}: {e}", cert_file.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificate found in {}", cert_file.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key_file)
        .map_err(|e| format!("can't read TLS key {}: {e}", key_file.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("the TLS certificate and key don't work together: {e}"))?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// A server-side TLS connection.
pub struct TlsConn(TlsStream<TcpStream>);

impl TlsConn {
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.0.get_ref().0.peer_addr().ok()
    }
}

impl AsyncRead for TlsConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

/// Lets tonic see the peer address (`Request::remote_addr`), as with a plain TCP connection.
impl tonic::transport::server::Connected for TlsConn {
    type ConnectInfo = tonic::transport::server::TcpConnectInfo;
    fn connect_info(&self) -> Self::ConnectInfo {
        self.0.get_ref().0.connect_info()
    }
}

/// Accepts connections on `listener` and yields them once their TLS handshake is done. Abort
/// the returned task to stop accepting.
pub fn incoming(
    listener: TcpListener,
    acceptor: TlsAcceptor,
) -> (ReceiverStream<Result<TlsConn, io::Error>>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(64);
    let task = tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    // Out of file descriptors and the like: wait a moment instead of spinning.
                    tracing::debug!("accept failed on a TLS listener: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if tx.is_closed() {
                break;
            }
            let _ = tcp.set_nodelay(true);
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(tls)) => {
                        let _ = tx.send(Ok(TlsConn(tls))).await;
                    }
                    Ok(Err(e)) => tracing::debug!("TLS handshake with {peer} failed: {e}"),
                    Err(_) => tracing::debug!("TLS handshake with {peer} timed out"),
                }
            });
        }
    });
    (ReceiverStream::new(rx), task)
}

/// Serves the HTTP router over TLS connections until `shutdown` resolves. Each request carries
/// the peer address as `ConnectInfo<SocketAddr>`, like `into_make_service_with_connect_info`.
pub async fn serve_http(
    mut conns: ReceiverStream<Result<TlsConn, io::Error>>,
    app: axum::Router,
    shutdown: impl std::future::Future<Output = ()>,
) {
    use tokio_stream::StreamExt;
    use tower::ServiceExt;

    tokio::pin!(shutdown);
    loop {
        let conn = tokio::select! {
            _ = &mut shutdown => break,
            next = conns.next() => match next {
                Some(Ok(conn)) => conn,
                Some(Err(_)) => continue,
                None => break,
            },
        };
        let peer = conn.peer_addr();
        let app = app.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(
                move |mut req: hyper::Request<hyper::body::Incoming>| {
                    if let Some(addr) = peer {
                        req.extensions_mut()
                            .insert(axum::extract::ConnectInfo(addr));
                    }
                    app.clone().oneshot(req)
                },
            );
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(conn), service)
                .with_upgrades()
                .await
            {
                tracing::debug!("HTTPS connection ended with an error: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A self-signed certificate for `localhost`, written as PEM files.
    fn cert_files(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf, String) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        (cert_path, key_path, cert_pem)
    }

    #[test]
    fn mismatched_or_missing_files_are_explained() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, _key, _) = cert_files(dir.path());
        let missing = dir.path().join("nope.pem");
        let err = acceptor(&cert, &missing, ALPN_HTTP).err().unwrap();
        assert!(err.contains("can't read TLS key"), "{err}");
        // A certificate file is not a key.
        let err = acceptor(&cert, &cert, ALPN_HTTP).err().unwrap();
        assert!(err.contains("TLS key"), "{err}");
    }

    #[tokio::test]
    async fn serves_https_and_keeps_the_client_address() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, cert_pem) = cert_files(dir.path());
        let acceptor = acceptor(&cert, &key, ALPN_HTTP).unwrap();

        let app = axum::Router::new().route(
            "/who",
            axum::routing::get(|axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<SocketAddr>| async move {
                addr.ip().to_string()
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (incoming, accept_task) = super::incoming(listener, acceptor);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_http(incoming, app, async {
            let _ = stop_rx.await;
        }));

        let trusting = reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap())
            .build()
            .unwrap();
        let body = trusting
            .get(format!("https://localhost:{port}/who"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "127.0.0.1");

        // A client that doesn't trust the certificate is refused, and plain HTTP gets nowhere.
        assert!(reqwest::get(format!("https://localhost:{port}/who"))
            .await
            .is_err());
        assert!(reqwest::get(format!("http://localhost:{port}/who"))
            .await
            .is_err());

        let _ = stop_tx.send(());
        server.await.unwrap();
        accept_task.abort();
    }
}
