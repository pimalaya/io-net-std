//! # Client certificate
//!
//! The client certificate over a real handshake, against an in-process
//! rustls server requiring one. Every certificate is generated per run: a
//! throwaway CA, which the client trusts, signing a server leaf for
//! `localhost` and a client leaf.

#![cfg(feature = "rustls-ring")]

use std::{env, fs, io::Write, net::TcpListener, path::PathBuf, process, sync::Arc, thread};

use io_free::buffer::Handle;
use io_net::{
    NetError,
    connect::{NetEndpoint, NetProfile},
};
use io_net_std::{
    NetHostStd,
    tls::{Tls, TlsClient, TlsProvider, TlsServer},
    view::{NetProfileView, NetView},
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};

/// PEM files for one run, written under a directory of their own.
struct Pki {
    dir: PathBuf,
    ca: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    server_cert: String,
    server_key: String,
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn pki(name: &str) -> Pki {
    let dir = env::temp_dir().join(format!("io-net-std-{name}-{}", process::id()));
    fs::create_dir_all(&dir).unwrap();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let server_key = KeyPair::generate().unwrap();
    let server_cert = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();

    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

    let pki = Pki {
        ca: dir.join("ca.pem"),
        client_cert: dir.join("client.pem"),
        client_key: dir.join("client.key.pem"),
        server_cert: server_cert.pem(),
        server_key: server_key.serialize_pem(),
        dir,
    };
    fs::write(&pki.ca, ca_cert.pem()).unwrap();
    fs::write(&pki.client_cert, client_cert.pem()).unwrap();
    fs::write(&pki.client_key, client_key.serialize_pem()).unwrap();
    pki
}

/// Serves one connection that must present a client certificate the CA
/// signed, answering `ok` once the handshake completes.
fn serve(pki: &Pki) -> (u16, thread::JoinHandle<Result<(), String>>) {
    let _ = default_provider().install_default();

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&pki.ca).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();

    let chain = CertificateDer::pem_slice_iter(pki.server_cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(pki.server_key.as_bytes()).unwrap();
    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        let conn = ServerConnection::new(Arc::new(config)).map_err(|e| e.to_string())?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"ok\n").map_err(|e| e.to_string())?;
        tls.flush().map_err(|e| e.to_string())
    });

    (port, handle)
}

/// A host trusting the CA, presenting the client certificate when
/// `client`, and the handle of its TLS stream to the server on `port`.
fn connect(pki: &Pki, client: bool, port: u16) -> (NetHostStd, Handle) {
    let tls = Tls {
        provider: Some(TlsProvider::Rustls),
        server: Some(TlsServer {
            cert: pki.ca.clone(),
        }),
        client: client.then(|| TlsClient {
            cert: pki.client_cert.clone(),
            key: pki.client_key.clone(),
        }),
        ..Default::default()
    };

    let mut view = NetView::default();
    view.profiles.insert(
        NetProfile::default(),
        NetProfileView {
            tls,
            ..Default::default()
        },
    );

    let mut host = NetHostStd::new(Arc::new(view));
    let endpoint = NetEndpoint::Tls {
        host: "localhost".into(),
        port,
        alpn: Vec::new(),
    };
    let handle = host.connect(endpoint, NetProfile::default()).unwrap();

    (host, handle)
}

#[test]
fn presents_the_client_certificate() {
    let pki = pki("client");
    let (port, server) = serve(&pki);
    let (mut host, handle) = connect(&pki, true, port);

    let mut buf = [0u8; 3];
    let n = host.read(handle, &mut buf, None).unwrap();

    assert_eq!(&buf[..n], b"ok\n");
    server.join().unwrap().unwrap();
}

/// Under TLS 1.3 the refusal arrives on the first read, not at connect.
#[test]
fn without_one_the_server_refuses() {
    let pki = pki("no-client");
    let (port, server) = serve(&pki);
    let (mut host, handle) = connect(&pki, false, port);

    let refused = host.read(handle, &mut [0u8; 3], None);

    assert!(
        matches!(refused, Err(NetError::Failed(_))),
        "expected a refusal, got {refused:?}"
    );
    assert!(server.join().unwrap().is_err());
}
