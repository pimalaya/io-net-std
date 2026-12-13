//! # No provider
//!
//! A build with no TLS feature: a TLS connect fails naming the features
//! that would bring a provider, and a plain TCP connect still succeeds.

#![cfg(not(any(
    feature = "rustls-aws",
    feature = "rustls-ring",
    feature = "native-tls"
)))]

use std::{error::Error, net::TcpListener, sync::Arc, thread};

use io_net::connect::{NetEndpoint, NetProfile};
use io_net_std::{NetHostStd, view::NetView};

#[test]
fn a_tls_connect_names_the_features_and_tcp_still_works() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let _ = listener.accept();
        }
    });

    let mut host = NetHostStd::new(Arc::new(NetView::default()));

    let tls = NetEndpoint::Tls {
        host: "127.0.0.1".into(),
        port,
        alpn: Vec::new(),
    };
    let err = host.connect(tls, NetProfile::default()).unwrap_err();
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        message.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    assert!(message.contains("`rustls-aws`"), "{message}");
    assert!(message.contains("`rustls-ring`"), "{message}");
    assert!(message.contains("`native-tls`"), "{message}");

    let tcp = NetEndpoint::Tcp {
        host: "127.0.0.1".into(),
        port,
    };
    assert!(host.connect(tcp, NetProfile::default()).is_ok());

    drop(host);
    let _ = server.join();
}
