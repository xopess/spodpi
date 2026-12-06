use std::{
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

pub struct Fixture {
    process: Child,
    _directory: tempfile::TempDir,
    pub address: SocketAddr,
    pub ca: PathBuf,
    pub files: PathBuf,
}

impl Fixture {
    pub fn spawn(mode: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let files = directory.path().to_owned();
        let ca = files.join("ca.pem");
        let ca_key = files.join("ca.key");
        let key = files.join("key.pem");
        let csr = files.join("request.pem");
        let cert = files.join("server.pem");
        let ext = files.join("extensions");
        std::fs::write(&ext, "subjectAltName=DNS:github.com\nextendedKeyUsage=serverAuth\n").unwrap();
        openssl(&files, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Local QA CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", ca_key.to_str().unwrap(), "-out", ca.to_str().unwrap()]);
        openssl(&files, &["req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=github.com",
            "-keyout", key.to_str().unwrap(), "-out", csr.to_str().unwrap()]);
        openssl(&files, &["x509", "-req", "-in", csr.to_str().unwrap(), "-CA", ca.to_str().unwrap(),
            "-CAkey", ca_key.to_str().unwrap(), "-CAcreateserial", "-days", "1", "-extfile",
            ext.to_str().unwrap(), "-out", cert.to_str().unwrap()]);
        let mut process = Command::new("python3")
            .args(["-c", include_str!("tls-server.py")])
            .arg(&files).arg(&cert).arg(&key).arg(mode)
            .stdout(Stdio::piped()).spawn().unwrap();
        let mut port = String::new();
        BufReader::new(process.stdout.take().unwrap()).read_line(&mut port).unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port.trim().parse().unwrap()));
        Self { process, _directory: directory, address, ca, files }
    }

    pub fn client(&self, trusted: bool) -> reqwest::Client {
        let mut builder = reqwest::Client::builder().no_proxy().https_only(true)
            .resolve("github.com", self.address).timeout(std::time::Duration::from_secs(3));
        if trusted {
            let certificate = reqwest::Certificate::from_pem(&std::fs::read(&self.ca).unwrap()).unwrap();
            builder = builder.tls_certs_only([certificate]);
        }
        builder.build().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn openssl(directory: &Path, arguments: &[&str]) {
    let output = Command::new("openssl").current_dir(directory).args(arguments).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}
