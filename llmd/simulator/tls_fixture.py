"""Generate ephemeral local test CA and leaf using the hosted OpenSSL CLI."""
from pathlib import Path
import subprocess


def make_pki(directory, san="IP:127.0.0.1", expired=False):
    root = Path(directory)
    ca_key, ca_cert = root / "ca.key", root / "ca.pem"
    key, csr, cert = root / "leaf.key", root / "leaf.csr", root / "leaf.pem"
    ext = root / "leaf.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=serverAuth\n"
                   f"subjectAltName={san}\n", encoding="ascii")

    def run(*args):
        subprocess.run(["openssl", *map(str, args)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                       timeout=20)

    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=LLMD ephemeral fixture CA", "-keyout", ca_key,
        "-out", ca_cert, "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=LLMD fixture leaf", "-keyout", key, "-out", csr)
    if expired:
        # x509 -days cannot express a past validity interval. CA issuance with
        # explicit UTC dates produces a correctly signed, already expired leaf.
        root = root.resolve()
        (root / "issued").mkdir()
        (root / "index.txt").touch()
        (root / "serial").write_text("01\n", encoding="ascii")
        config = root / "ca.cnf"
        config.write_text(
            "[ca]\ndefault_ca=fixture\n[fixture]\n"
            f'database="{root / "index.txt"}"\n'
            f'new_certs_dir="{root / "issued"}"\n'
            f'serial="{root / "serial"}"\n'
            "default_md=sha256\npolicy=fixture_policy\n"
            "[fixture_policy]\ncommonName=supplied\n", encoding="utf-8")
        run("ca", "-batch", "-notext", "-config", config, "-cert", ca_cert,
            "-keyfile", ca_key, "-in", csr, "-out", cert, "-extfile", ext,
            "-startdate", "20000101000000Z", "-enddate", "20000102000000Z")
        check = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout",
                                "-checkend", "0"], capture_output=True, timeout=20)
        if check.returncode != 1:
            raise RuntimeError("fixture leaf must be expired")
    else:
        run("x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
            "-CAcreateserial", "-days", "2", "-out", cert, "-extfile", ext)
    return ca_cert, cert, key
