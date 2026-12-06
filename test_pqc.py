#!/usr/bin/env python3
"""
test_pqc.py: post-quantum readiness from TLS logs, x509 logs, Wazuh package
inventory and CycloneDX CBOMs. Proves the key exchange classification (including
older Zeek's unknown-<code point> names), the counts, the three Wazuh shapes, the
version thresholds, the CBOM reader on real Crypto-BOM output, and the
minimisation promises, plus seal, verify and tamper detection.

Run: ~/.beacon/venv/bin/python test_pqc.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pqc  # noqa: E402

ZEEK_SSL = "\n".join([
    "#separator \\x09",
    "#path\tssl",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\testablished",
    "1764800000.1\tC1\t10.0.0.11\t50001\t10.1.1.5\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\tX25519MLKEM768\tintranet.bank.example\tT",
    "1764800001.1\tC2\t10.0.0.12\t50002\t10.1.1.5\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\tunknown-4588\tintranet.bank.example\tT",
    "1764800002.1\tC3\t10.0.0.13\t50003\t10.1.1.9\t8443\tTLSv13\tTLS_AES_256_GCM_SHA384\tx25519\tcore.bank.example\tT",
    "1764800003.1\tC4\t10.0.0.14\t50004\t10.1.1.9\t8443\tTLSv12\tTLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\tsecp256r1\tcore.bank.example\tT",
    "1764800004.1\tC5\t10.0.0.15\t50005\t10.1.1.20\t443\tTLSv12\tTLS_RSA_WITH_AES_128_CBC_SHA\t-\tlegacy.bank.example\tT",
    "1764800005.1\tC6\t10.0.0.16\t50006\t203.0.113.50\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\t-\tsecret-browsing.example\tT",
    "1764800006.1\tC7\t10.0.0.17\t50007\t203.0.113.51\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\tX25519Kyber768Draft00\tcdn.example\tT",
    "1764800007.1\tC8\t10.0.0.18\t50008\t10.1.1.5\t443\tTLSv13\t-\t-\t-\tF",
    "garbage line with the wrong field count",
]) + "\n"

ECS_SSL = "\n".join([
    json.dumps({"@timestamp": "2026-12-04T12:00:00Z", "source": {"ip": "10.0.0.30"},
                "destination": {"ip": "10.1.1.40", "port": 636},
                "ssl": {"version": "TLSv13", "curve": "SecP256r1MLKEM768", "established": True}}),
    "{not json",
]) + "\n"

ZEEK_X509 = "\n".join([
    "#separator \\x09",
    "#path\tx509",
    "#fields\tts\tfingerprint\tcertificate.key_alg\tcertificate.key_type\tcertificate.key_length\tcertificate.sig_alg",
    "1764800000.1\tF1\trsaEncryption\trsa\t2048\tsha256WithRSAEncryption",
    "1764800000.2\tF1\trsaEncryption\trsa\t2048\tsha256WithRSAEncryption",
    "1764800000.3\tF2\trsaEncryption\trsa\t1024\tsha1WithRSAEncryption",
    "1764800000.4\tF3\tid-ecPublicKey\tecdsa\t256\tecdsa-with-SHA256",
    "1764800000.5\tF4\tml-dsa-65\t-\t-\tml-dsa-65",
]) + "\n"

WAZUH_API = json.dumps({"data": {"affected_items": [
    {"agent_id": "001", "name": "openssl", "version": "3.0.13-0ubuntu3.4"},
    {"agent_id": "001", "name": "openssh-server", "version": "1:8.9p1-3ubuntu0.10"},
    {"agent_id": "002", "name": "libssl3t64", "version": "3.5.1-1"},
    {"agent_id": "002", "name": "openssh-server", "version": "1:10.0p1-5"},
    {"agent_id": "003", "name": "openssl-libs", "version": "1:3.2.2-6.el9"},
    {"agent_id": "003", "name": "openssh-server", "version": "9.9p1-7.el9"},
    {"agent_id": "003", "name": "bash", "version": "5.1"},
]}})

WAZUH_INDEXER = json.dumps({"hits": {"hits": [
    {"_source": {"agent": {"id": "004"}, "package": {"name": "openssl", "version": "3.5.0-1"}}},
]}})

WAZUH_NDJSON = json.dumps({"agent": {"id": "005"}, "package": {"name": "openssh", "version": "7.4p1"}}) + "\n"

CBOM = os.path.join(HERE, "samples", "crypto-bom-sample.cbom.json")


class Classify(unittest.TestCase):
    def test_classes(self):
        c = pqc.classify_kex
        self.assertEqual(c("TLSv13", "x", "X25519MLKEM768"), ("pq_hybrid", "X25519MLKEM768"))
        self.assertEqual(c("TLSv13", "x", "unknown-4588"), ("pq_hybrid", "X25519MLKEM768"))
        self.assertEqual(c("TLSv13", "x", "unknown-4587"), ("pq_hybrid", "SecP256r1MLKEM768"))
        self.assertEqual(c("TLSv13", "x", "MLKEM1024"), ("pq_only", "MLKEM1024"))
        self.assertEqual(c("TLSv13", "x", "X25519Kyber768Draft00")[0], "pq_draft")
        self.assertEqual(c("TLSv13", "x", "x25519"), ("classical", "x25519"))
        self.assertEqual(c("TLSv12", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", None)[0], "classical")
        self.assertEqual(c("TLSv12", "TLS_RSA_WITH_AES_128_CBC_SHA", None)[0], "classical_rsa_no_fs")
        self.assertEqual(c("TLSv13", "TLS_AES_128_GCM_SHA256", None), ("not_recorded", None))
        self.assertEqual(c("TLS 1.3", "", "unknown-9999"), ("classical", "unknown-9999"))


class TLS(unittest.TestCase):
    def test_zeek_counts(self):
        t = pqc.observe_tls([(pqc_text(ZEEK_SSL), "auto")])
        self.assertEqual(t["sessions"], 7)                    # not-established and garbage excluded
        self.assertEqual(t["totals"]["not_established"], 1)
        self.assertEqual(t["totals"]["lines_unparseable"], 1)
        self.assertEqual(t["by_class"]["pq_hybrid"], 2)
        self.assertEqual(t["by_class"]["pq_draft"], 1)
        self.assertEqual(t["by_class"]["classical"], 2)
        self.assertEqual(t["by_class"]["classical_rsa_no_fs"], 1)
        self.assertEqual(t["by_class"]["not_recorded"], 1)
        self.assertEqual(t["pq_sessions"], 3)
        self.assertEqual(t["pq_fraction_of_known"], 0.5)
        self.assertEqual(t["by_group"]["X25519MLKEM768"], 2)
        servers = [s["server"] for s in t["internal_servers_classical_only_top"]]
        self.assertEqual(servers, ["10.1.1.9", "10.1.1.20"])  # 10.1.1.5 negotiated PQ
        self.assertEqual(t["internal_servers_classical_only_top"][0]["ports"], ["8443"])

    def test_deprecated_sessions(self):
        lines = [
            {"ts": 1, "id.resp_h": "10.0.0.1", "version": "TLSv10", "cipher": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
             "curve": "secp256r1", "established": True},
            {"ts": 2, "id.resp_h": "10.0.0.2", "version": "TLSv12", "cipher": "TLS_RSA_WITH_AES_128_GCM_SHA256",
             "established": True},
            {"ts": 3, "id.resp_h": "10.0.0.3", "version": "TLSv11", "cipher": "TLS_RSA_WITH_AES_128_CBC_SHA",
             "established": True},
            {"ts": 4, "id.resp_h": "10.0.0.4", "version": "TLSv13", "cipher": "TLS_AES_128_GCM_SHA256",
             "curve": "x25519", "established": True},
            {"ts": 5, "id.resp_h": "10.0.0.5", "version": "TLS 1.0", "cipher": "x", "established": True},
        ]
        t = pqc.observe_tls([("\n".join(json.dumps(x) for x in lines), "auto")])
        self.assertEqual(t["legacy_version_sessions"], 3)   # TLSv10, TLSv11, "TLS 1.0"
        self.assertEqual(t["deprecated_sessions"], 4)       # plus TLS 1.2 RSA key transport; the 1.1 RSA one counts once

    def test_ecs(self):
        t = pqc.observe_tls([(ECS_SSL, "auto")])
        self.assertEqual(t["by_class"]["pq_hybrid"], 1)
        self.assertEqual(t["totals"]["lines_unparseable"], 1)
        self.assertEqual(t["internal_servers_classical_only"], 0)

    def test_minimisation(self):
        blob = json.dumps(pqc.observe_tls([(ZEEK_SSL, "auto")]))
        for leak in ("10.0.0.11", "10.0.0.16", "203.0.113.50", "secret-browsing", "intranet.bank",
                     "core.bank", "cdn.example"):
            self.assertNotIn(leak, blob, leak)


def pqc_text(s):
    return s


class Certs(unittest.TestCase):
    def test_x509(self):
        c = pqc.observe_certs([(ZEEK_X509, "auto")])
        self.assertEqual(c["distinct_certificates"], 4)       # F1 seen twice
        self.assertEqual(c["by_key"]["RSA-2048"], 1)
        self.assertEqual(c["by_key"]["ML-DSA"], 1)
        self.assertEqual(c["quantum_vulnerable"], 3)          # ML-DSA is not
        self.assertEqual(c["rsa_under_2048"], 1)
        self.assertEqual(c["signed_with_md5_or_sha1"], 1)
        self.assertEqual(c["ca_flag_logged"], 0)
        self.assertEqual(c["ca_ecdsa_p256"], 0)              # no CA flag logged: not guessed
        self.assertIn("could not run", c["ca_ecdsa_p256_note"])

    def test_p256_ca(self):
        log = "\n".join([
            "#separator \\x09", "#path\tx509",
            "#fields\tts\tfingerprint\tcertificate.subject\tcertificate.key_type\tcertificate.key_length"
            "\tcertificate.curve\tcertificate.sig_alg\tbasic_constraints.ca",
            "1.1\tA1\tCN=Example P256 CA\tecdsa\t256\tprime256v1\tecdsa-with-SHA256\tT",
            "1.2\tA2\tCN=Example P384 CA\tecdsa\t384\tsecp384r1\tecdsa-with-SHA384\tT",
            "1.3\tA3\tCN=www.example.org\tecdsa\t256\tprime256v1\tecdsa-with-SHA256\tF",
            "1.4\tA4\tCN=Example RSA CA\trsa\t4096\t-\tsha256WithRSAEncryption\tT",
        ]) + "\n"
        c = pqc.observe_certs([(log, "auto")])
        self.assertEqual(c["ca_flag_logged"], 4)
        self.assertEqual(c["ca_ecdsa_p256"], 1)              # a P-256 leaf is fine; only the CA counts
        self.assertEqual(c["ca_ecdsa_p256_subjects"], ["CN=Example P256 CA"])
        self.assertIn("2027-03-15", c["ca_ecdsa_p256_note"])


class Libraries(unittest.TestCase):
    def test_versions(self):
        self.assertEqual(pqc._ver("1:9.6p1-3ubuntu13.5"), (9, 6))
        self.assertEqual(pqc._ver("3.0.13-0ubuntu3.4"), (3, 0, 13))
        self.assertIsNone(pqc._ver(""))

    def test_three_wazuh_shapes(self):
        h = pqc.observe_libraries([WAZUH_API, WAZUH_INDEXER, WAZUH_NDJSON])
        self.assertEqual(h["hosts_seen"], 5)
        self.assertEqual(h["openssl"], {"pq_by_default": 2, "older": 2, "not_seen": 1})
        self.assertEqual(h["openssh"], {"mlkem_by_default": 1, "pq_hybrid_by_default": 1,
                                        "older": 2, "not_seen": 1})
        self.assertEqual(h["hosts_with_older_libraries_sample"], ["001", "003", "005"])


class Cbom(unittest.TestCase):
    def test_crypto_bom_output(self):
        with open(CBOM) as f:
            c = pqc.observe_cbom(f.read(), "sample.cbom.json")
        self.assertEqual(c["tools"], ["cbom-tool"])
        self.assertEqual(c["quantum_vulnerable"], 7)
        self.assertIn("RSA-2048", c["quantum_vulnerable_names"])
        self.assertEqual(c["algorithms"], c["quantum_vulnerable"] + c["post_quantum"] + c["level_not_set"])

    def test_deprecated_algorithms_in_cbom(self):
        with open(os.path.join(HERE, "samples", "crypto-bom-sample.cbom.json")) as f:
            c = pqc.observe_cbom(f.read(), "sample")
        self.assertEqual(c["deprecated_names"], ["AES-ECB-mode", "MD5", "RSA-1024"])
        for good in ("AES-256-GCM", "SHA-256", "RSA-2048", "ML-KEM", "CHACHA20-POLY1305"):
            self.assertFalse(pqc._deprecated_algorithm({"name": good}), good)
        for bad in ("SHA-1", "sha1WithRSAEncryption", "3DES", "RC4", "DES-CBC", "RSA 1024"):
            self.assertTrue(pqc._deprecated_algorithm({"name": bad}), bad)

    def test_not_cyclonedx(self):
        self.assertIn("error", pqc.observe_cbom('{"spdxVersion": "SPDX-2.3"}', "x.json"))
        self.assertIn("error", pqc.observe_cbom("nope", "x.json"))


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.files = {}
        for name, text in (("ssl.log", ZEEK_SSL), ("x509.log", ZEEK_X509), ("pkgs.json", WAZUH_API)):
            p = os.path.join(self.d, name)
            with open(p, "w") as f:
                f.write(text)
            self.files[name] = p

    def tearDown(self):
        shutil.rmtree(self.d)

    def run_cli(self, *a):
        return subprocess.run([sys.executable, os.path.join(HERE, "pqc.py")] + list(a),
                              capture_output=True, text=True, timeout=60)

    def test_collect_verify_tamper_and_no_raw_log(self):
        out = os.path.join(self.d, "out")
        r = self.run_cli("collect", "--tls-log", self.files["ssl.log"], "--x509-log", self.files["x509.log"],
                         "--wazuh-packages", self.files["pkgs.json"], "--cbom", CBOM,
                         "--subject", "test-bank", "--out-dir", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        pkg_path = os.path.join(out, "package.json")
        self.assertEqual(self.run_cli("verify", pkg_path).returncode, 0)
        with open(pkg_path) as f:
            pkg = json.load(f)
        p = pkg["items"][0]["observation"]["pqc_readiness"]
        self.assertEqual(sorted(p["lenses_covered"]),
                         ["keys_and_certs_exist", "negotiated", "possible", "possible_in_code"])
        self.assertTrue(all(not ref["retained"] for refs in p["inputs"].values() for ref in refs))
        everything = ""
        for root, _, files in os.walk(out):
            for fn in files:
                with open(os.path.join(root, fn)) as f:
                    everything += f.read()
        for leak in ("10.0.0.11", "203.0.113.50", "secret-browsing"):
            self.assertNotIn(leak, everything, leak)
        p["tls_key_exchange"]["pq_sessions"] += 5
        with open(pkg_path, "w") as f:
            json.dump(pkg, f)
        self.assertNotEqual(self.run_cli("verify", pkg_path).returncode, 0)

    def test_needs_an_input(self):
        r = self.run_cli("collect", "--subject", "x", "--out-dir", os.path.join(self.d, "o"))
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
