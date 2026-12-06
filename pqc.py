#!/usr/bin/env python3
"""
pqc.py, Beacon Collector: post-quantum readiness from data the org already has (export mode).

A cryptography inventory is four lenses reconciled into one record:
  1. what is negotiated   (network observation)        <- Zeek ssl.log, Security Onion
  2. what keys and certs exist                           <- Zeek x509.log; any CycloneDX CBOM
  3. what is possible     (installed crypto libraries)   <- Wazuh syscollector packages
  4. what you cannot see  (third parties)                <- NOT covered; ask vendors for a CBOM
This module seals lenses 1 to 3 from exports, and says in every package that lens 4
is missing. It never scans anything itself and never rates.

Inputs (any combination, at least one):
  --tls-log    Zeek ssl.log (TSV or JSON lines), e.g. from Security Onion's /nsm/zeek/logs,
               or an Elastic/ECS export of the same records. The `curve` field holds the
               key exchange group the server chose; Zeek names the hybrids
               (X25519MLKEM768 is code point 4588) and older Zeek writes "unknown-4588".
  --x509-log   Zeek x509.log (TSV or JSON lines): certificate key types and sizes.
  --wazuh-packages  Wazuh syscollector package inventory: an API response
               (data.affected_items), an indexer search response (hits.hits[]._source),
               or JSON lines of either item shape.
  --cbom       A CycloneDX 1.6 CBOM, e.g. from Gary Rimar's Crypto-BOM
               (https://github.com/garyrimar/Crypto-BOM), which reads code, servers,
               network devices and cloud key stores.

Minimised on purpose, like ai-usage:
  - Client addresses are never read into the output. External server addresses and
    names are counted, never listed (they describe what people browse).
  - Internal (RFC 1918, carrier-grade NAT, IPv6 ULA) server addresses that negotiated only classical
    key exchange ARE listed, up to 25: they are the org's own systems to fix.
  - Raw inputs are not retained; each is recorded by SHA-256, size and line count.

Usage:
  pqc.py collect [--tls-log ssl.log ...] [--x509-log x509.log ...]
                 [--wazuh-packages pkgs.json ...] [--cbom app.cbom.json ...]
                 --subject NAME [--format auto] [--sign --home ~/.beacon] [--out-dir out-pqc]
  pqc.py verify PACKAGE.json [--registry DIR] [--blobs DIR]
"""
import argparse
import ipaddress
import json
import os
import re
import sys

import beaconlib as bl
from aiusage import rows, _first, _ts

SLOT = "pqc:crypto-observed"
VERSION = "0.1.0"
LIST_CAP = 25

# --- lens 1: TLS key exchange -------------------------------------------------
VERSION_FIELDS = ("version", "ssl.version", "tls.version", "zeek.ssl.version")
CIPHER_FIELDS = ("cipher", "ssl.cipher", "tls.cipher", "zeek.ssl.cipher")
GROUP_FIELDS = ("curve", "ssl.curve", "tls.curve", "zeek.ssl.curve")
ESTABLISHED_FIELDS = ("established", "ssl.established", "tls.established", "zeek.ssl.established")
RESP_H_FIELDS = ("id.resp_h", "destination.ip", "server.ip", "resp_h")
RESP_P_FIELDS = ("id.resp_p", "destination.port", "server.port", "resp_p")
TIME_FIELDS = ("ts", "@timestamp", "timestamp", "time")

# TLS named groups that carry a post-quantum component (IANA code points; Zeek names).
PQ_GROUPS = {
    "x25519mlkem768": ("X25519MLKEM768", "pq_hybrid"),
    "secp256r1mlkem768": ("SecP256r1MLKEM768", "pq_hybrid"),
    "secp384r1mlkem1024": ("SecP384r1MLKEM1024", "pq_hybrid"),
    "mlkem512": ("MLKEM512", "pq_only"),
    "mlkem768": ("MLKEM768", "pq_only"),
    "mlkem1024": ("MLKEM1024", "pq_only"),
    # pre-standard Kyber draft used by browsers in 2024; obsolete, still better than none
    "x25519kyber768draft00": ("X25519Kyber768Draft00", "pq_draft"),
}
# Protocol versions deprecated by RFC 8996 (TLS 1.0, 1.1) and earlier SSL. Zeek writes
# "TLSv10"; other tools write "TLS 1.0" or "1.0". Compared after stripping to alnum.
LEGACY_VERSIONS = {"sslv2", "sslv3", "tlsv10", "tlsv11", "tls10", "tls11", "10", "11"}


def _legacy_version(v):
    return bool(v) and re.sub(r"[^a-z0-9]", "", str(v).lower()) in LEGACY_VERSIONS


PQ_CODEPOINTS = {"4588": "x25519mlkem768", "4587": "secp256r1mlkem768",
                 "4589": "secp384r1mlkem1024", "512": "mlkem512", "513": "mlkem768",
                 "514": "mlkem1024", "25497": "x25519kyber768draft00"}


def classify_kex(version, cipher, group):
    """Return (class, group_display_name).

    Classes: pq_hybrid, pq_only, pq_draft, classical, classical_rsa_no_fs, not_recorded.
    Post-quantum groups exist only in TLS 1.3, so anything older is classical whatever
    group was logged."""
    g = (group or "").strip()
    gl = g.lower().replace("-", "").replace("_", "")
    m = re.fullmatch(r"unknown(\d+)", gl)
    if m and m.group(1) in PQ_CODEPOINTS:
        gl = PQ_CODEPOINTS[m.group(1)]
    if gl in PQ_GROUPS:
        name, cls = PQ_GROUPS[gl]
        return cls, name
    v = (version or "").upper().replace(" ", "").replace(".", "").replace("_", "")
    c = (cipher or "").upper()
    if g:
        return "classical", g
    if c.startswith("TLS_RSA_") or c.startswith("SSL_RSA_"):
        return "classical_rsa_no_fs", "RSA key transport"
    if "TLS13" in v or "TLSV13" in v or v == "13":
        return "not_recorded", None
    if v or c:
        return "classical", "(group not logged; pre-TLS 1.3)"
    return "not_recorded", None


def _truthy(v):
    if v is None:
        return None
    return str(v).strip().lower() in ("t", "true", "1", "yes")


INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC 1918
    "100.64.0.0/10",                                    # carrier-grade NAT, often internal
    "fc00::/7")]                                        # IPv6 unique local


def _private(ip):
    """Internal by explicit ranges. Python's is_private also counts documentation and
    other reserved ranges, which are not the org's own systems."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in INTERNAL_NETS if n.version == a.version)


def observe_tls(inputs):
    by_class = {k: 0 for k in ("pq_hybrid", "pq_only", "pq_draft", "classical",
                               "classical_rsa_no_fs", "not_recorded")}
    by_group, by_version = {}, {}
    internal = {}
    totals = {"records_parsed": 0, "lines_unparseable": 0, "not_established": 0}
    window = [None, None]
    deprecated = legacy_ver = 0
    for text, fmt in inputs:
        for r in rows(text, fmt):
            if r is None:
                totals["lines_unparseable"] += 1
                continue
            totals["records_parsed"] += 1
            if _truthy(_first(r, ESTABLISHED_FIELDS)) is False:
                totals["not_established"] += 1
                continue
            ts = _ts(_first(r, TIME_FIELDS))
            if ts:
                window[0] = min(window[0], ts) if window[0] else ts
                window[1] = max(window[1], ts) if window[1] else ts
            version = _first(r, VERSION_FIELDS)
            cls, gname = classify_kex(version, _first(r, CIPHER_FIELDS), _first(r, GROUP_FIELDS))
            by_class[cls] += 1
            lv = _legacy_version(version)
            legacy_ver += 1 if lv else 0
            if lv or cls == "classical_rsa_no_fs":
                deprecated += 1
            if gname:
                by_group[gname] = by_group.get(gname, 0) + 1
            if version:
                by_version[version] = by_version.get(version, 0) + 1
            resp = _first(r, RESP_H_FIELDS)
            if resp and _private(resp):
                e = internal.setdefault(resp, {"server": resp, "sessions": 0, "pq": 0, "ports": {}})
                e["sessions"] += 1
                if cls.startswith("pq_"):
                    e["pq"] += 1
                p = _first(r, RESP_P_FIELDS)
                if p:
                    e["ports"][p] = e["ports"].get(p, 0) + 1
    sessions = sum(by_class.values())
    pq = by_class["pq_hybrid"] + by_class["pq_only"] + by_class["pq_draft"]
    known = sessions - by_class["not_recorded"]
    classical_only = [
        {"server": e["server"], "sessions": e["sessions"],
         "ports": sorted(e["ports"], key=lambda k: -e["ports"][k])[:3]}
        for e in sorted(internal.values(), key=lambda e: -e["sessions"]) if e["pq"] == 0]
    return {
        "sessions": sessions,
        "by_class": by_class,
        "pq_sessions": pq,
        "pq_fraction_of_known": round(pq / known, 3) if known else None,
        "classical_fraction_of_known": round((known - pq) / known, 3) if known else None,
        "by_group": dict(sorted(by_group.items(), key=lambda kv: -kv[1])),
        "by_version": dict(sorted(by_version.items(), key=lambda kv: -kv[1])),
        "legacy_version_sessions": legacy_ver,
        "deprecated_sessions": deprecated,
        "deprecated_note": "sessions on TLS 1.1 or older (RFC 8996) or with RSA key transport (no "
                           "forward secrecy); either one counts once",
        "internal_servers_seen": len(internal),
        "internal_servers_classical_only": len(classical_only),
        "internal_servers_classical_only_top": classical_only[:LIST_CAP],
        "totals": totals,
        "window": {"first": window[0], "last": window[1]},
        "meaning": "classical key exchange recorded today can be decrypted later by a "
                   "quantum computer (harvest now, decrypt later); this is the urgent lens",
    }


# --- lens 2a: certificates from x509.log ---------------------------------------
FP_FIELDS = ("fingerprint", "id", "x509.fingerprint", "hash.sha256", "tls.server.hash.sha256")
KEYTYPE_FIELDS = ("certificate.key_type", "certificate.key_alg", "x509.public_key_algorithm",
                  "key_type", "key_alg")
KEYLEN_FIELDS = ("certificate.key_length", "x509.public_key_size", "key_length")
SIGALG_FIELDS = ("certificate.sig_alg", "x509.signature_algorithm", "sig_alg")
CURVE_FIELDS = ("certificate.curve", "x509.public_key_curve", "curve")
CA_FIELDS = ("basic_constraints.ca", "x509.basic_constraints.ca")
SUBJECT_FIELDS = ("certificate.subject", "x509.subject.distinguished_name", "subject")
P256_NAMES = ("prime256v1", "secp256r1", "p-256", "p256", "nist p-256")
CHROME_P256_CA_CUTOFF = "2027-03-15"


def _is_p256(fam, bits, curve):
    c = (curve or "").strip().lower()
    if c and c != "-":
        return c in P256_NAMES
    return fam == "EC" and bits == 256      # no curve recorded: 256-bit EC is P-256 in practice


def _key_family(t):
    t = (t or "").lower()
    if "ml-dsa" in t or "mldsa" in t or "dilithium" in t:
        return "ML-DSA"
    if "slh-dsa" in t or "sphincs" in t:
        return "SLH-DSA"
    if "rsa" in t:
        return "RSA"
    if "ec" in t or "ecdsa" in t:
        return "EC"
    if "dsa" in t:
        return "DSA"
    if "ed25519" in t:
        return "Ed25519"
    if "ed448" in t:
        return "Ed448"
    return "unknown"


def observe_certs(inputs):
    seen = {}
    unparseable = 0
    for text, fmt in inputs:
        for r in rows(text, fmt):
            if r is None:
                unparseable += 1
                continue
            fp = _first(r, FP_FIELDS)
            if not fp or fp in seen:
                continue
            fam = _key_family(_first(r, KEYTYPE_FIELDS))
            try:
                bits = int(float(_first(r, KEYLEN_FIELDS) or 0)) or None
            except ValueError:
                bits = None
            seen[fp] = (fam, bits, (_first(r, SIGALG_FIELDS) or "").lower(),
                        _truthy(_first(r, CA_FIELDS)), _first(r, CURVE_FIELDS),
                        _first(r, SUBJECT_FIELDS))
    by_key, weak_rsa, weak_sig, qv = {}, 0, 0, 0
    ca_seen, p256_ca = 0, []
    for fam, bits, sig, is_ca, curve, subject in seen.values():
        if is_ca is not None:
            ca_seen += 1
        if is_ca and _is_p256(fam, bits, curve):
            p256_ca.append(subject or "(subject not logged)")
        k = "%s-%s" % (fam, bits) if bits else fam
        by_key[k] = by_key.get(k, 0) + 1
        if fam == "RSA" and bits and bits < 2048:
            weak_rsa += 1
        if "md5" in sig or "sha1" in sig:
            weak_sig += 1
        if fam in ("RSA", "EC", "DSA", "Ed25519", "Ed448"):
            qv += 1
    return {
        "distinct_certificates": len(seen),
        "by_key": dict(sorted(by_key.items(), key=lambda kv: -kv[1])),
        "quantum_vulnerable": qv,
        "rsa_under_2048": weak_rsa,
        "signed_with_md5_or_sha1": weak_sig,
        "ca_flag_logged": ca_seen,
        "ca_ecdsa_p256": len(p256_ca),
        "ca_ecdsa_p256_subjects": sorted(set(p256_ca))[:25],
        "ca_ecdsa_p256_note": ("Chrome intends to stop trusting CA keys using ECDSA P-256 as of %s; "
                               "a site whose certificate chains to one of these CAs needs a new "
                               "certificate from a different CA before then. Counted only where the "
                               "log records basic_constraints.ca (Zeek x509.log does); %s"
                               % (CHROME_P256_CA_CUTOFF,
                                  "no CA flag was logged, so this check could not run"
                                  if not ca_seen else "CA certificates were seen")),
        "lines_unparseable": unparseable,
        "meaning": "certificate keys must be replaced before a quantum computer can forge "
                   "signatures; less urgent than key exchange, since a forgery needs the "
                   "computer to exist, but certificate lifecycles are long",
    }


# --- lens 3: installed crypto libraries from Wazuh ------------------------------
OPENSSL_RE = re.compile(r"^(openssl|openssl-libs|openssl3|openssl3-libs|libssl\d[\w.]*)$", re.I)
OPENSSH_RE = re.compile(r"^(openssh|openssh-server|openssh-client|openssh-clients)$", re.I)


def _ver(s):
    """'1:9.6p1-3ubuntu13.5' -> (9, 6); '3.0.13-0ubuntu3.4' -> (3, 0, 13)."""
    s = (s or "").split(":", 1)[-1]
    m = re.match(r"(\d+(?:\.\d+)*)", s)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def _wazuh_items(text):
    """Yield (agent, name, version) from any of the supported Wazuh shapes."""
    def from_obj(o, agent_hint=None):
        if not isinstance(o, dict):
            return
        if "data" in o and isinstance(o["data"], dict):
            for it in o["data"].get("affected_items", []) or []:
                yield from from_obj(it, agent_hint)
            return
        if "hits" in o and isinstance(o["hits"], dict):
            for h in o["hits"].get("hits", []) or []:
                yield from from_obj(h.get("_source", {}), agent_hint)
            return
        pkg = o.get("package") if isinstance(o.get("package"), dict) else o
        agent = o.get("agent_id")
        if agent is None and isinstance(o.get("agent"), dict):
            agent = o["agent"].get("id") or o["agent"].get("name")
        if agent is None:
            agent = agent_hint
        name, ver = pkg.get("name"), pkg.get("version")
        if name:
            yield (str(agent) if agent is not None else None, str(name), str(ver or ""))
    t = text.strip()
    if not t:
        return
    try:
        yield from from_obj(json.loads(t))
        return
    except ValueError:
        pass
    for line in t.splitlines():
        try:
            yield from from_obj(json.loads(line))
        except ValueError:
            continue


def observe_libraries(texts):
    hosts = {}
    for text in texts:
        for agent, name, ver in _wazuh_items(text):
            h = hosts.setdefault(agent or "(agent not given)", {"openssl": None, "openssh": None})
            v = _ver(ver)
            if OPENSSL_RE.match(name):
                if v and (h["openssl"] is None or v > h["openssl"]):
                    h["openssl"] = v
            elif OPENSSH_RE.match(name):
                if v and (h["openssh"] is None or v > h["openssh"]):
                    h["openssh"] = v
    ossl = {"pq_by_default": 0, "older": 0, "not_seen": 0}
    ossh = {"mlkem_by_default": 0, "pq_hybrid_by_default": 0, "older": 0, "not_seen": 0}
    upgrade = []
    for agent, h in sorted(hosts.items()):
        o, s = h["openssl"], h["openssh"]
        if o is None:
            ossl["not_seen"] += 1
        elif o >= (3, 5):
            ossl["pq_by_default"] += 1
        else:
            ossl["older"] += 1
        if s is None:
            ossh["not_seen"] += 1
        elif s >= (10, 0):
            ossh["mlkem_by_default"] += 1
        elif s >= (9, 0):
            ossh["pq_hybrid_by_default"] += 1
        else:
            ossh["older"] += 1
        if (o is not None and o < (3, 5)) or (s is not None and s < (9, 0)):
            upgrade.append(agent)
    return {
        "hosts_seen": len(hosts),
        "openssl": ossl,
        "openssh": ossh,
        "hosts_with_older_libraries": len(upgrade),
        "hosts_with_older_libraries_sample": upgrade[:LIST_CAP],
        "thresholds": {
            "openssl": "3.5 or later offers X25519MLKEM768 by default",
            "openssh": "9.0 or later uses a hybrid post-quantum key exchange by default "
                       "(sntrup761x25519); 10.0 or later defaults to mlkem768x25519",
        },
        "meaning": "what is possible, not what is used: distributions backport, and many "
                   "applications (Java, Go, .NET, browsers) carry their own TLS code",
    }


# --- lens 2b: a CycloneDX CBOM from another tool ---------------------------------
DEPRECATED_TOKENS = {"des", "3des", "tdea", "tripledes", "rc2", "rc4", "ecb", "md4", "md5"}


def _deprecated_algorithm(comp):
    """Broken or deprecated TODAY (not merely quantum-vulnerable): MD4/MD5, SHA-1,
    DES/3DES, RC2/RC4, ECB mode, RSA under 2048 bits. Also any algorithm the CBOM's
    own tool flagged with a '...:risk' property (Crypto-BOM writes cbom-tool:risk)."""
    name = str(comp.get("name") or "")
    low = name.lower()
    flat = re.sub(r"[^a-z0-9]", "", low)
    tokens = set(t for t in re.split(r"[^a-z0-9]+", low) if t)
    if tokens & DEPRECATED_TOKENS or "md5" in flat or "md4" in flat or re.search(r"sha1(?!\d)", flat) \
            or "rc4" in flat or "tripledes" in flat:
        return True
    m = re.search(r"rsa\D{0,3}(\d{3,4})\b", low)
    if m and int(m.group(1)) < 2048:
        return True
    return any(str(p.get("name", "")).endswith(":risk") for p in comp.get("properties", []) or []
               if isinstance(p, dict))


def observe_cbom(text, name):
    try:
        bom = json.loads(text)
    except ValueError:
        return {"file": name, "error": "not valid JSON"}
    if bom.get("bomFormat") != "CycloneDX":
        return {"file": name, "error": "not a CycloneDX document"}
    tools = (bom.get("metadata") or {}).get("tools")
    tool_names = []
    if isinstance(tools, dict):
        tools = tools.get("components", []) or []
    for t in tools or []:
        if isinstance(t, dict) and t.get("name"):
            tool_names.append(t["name"])
    vuln, pq, unset, vuln_names, dep_names = 0, 0, 0, [], []
    for c in bom.get("components", []) or []:
        cp = c.get("cryptoProperties") or {}
        if cp.get("assetType") != "algorithm":
            continue
        if _deprecated_algorithm(c):
            dep_names.append(c.get("name"))
        lvl = (cp.get("algorithmProperties") or {}).get("nistQuantumSecurityLevel")
        if lvl is None:
            unset += 1
        elif int(lvl) == 0:
            vuln += 1
            vuln_names.append(c.get("name"))
        else:
            pq += 1
    return {"file": name, "spec_version": bom.get("specVersion"), "tools": tool_names,
            "algorithms": vuln + pq + unset, "quantum_vulnerable": vuln,
            "post_quantum": pq, "level_not_set": unset,
            "quantum_vulnerable_names": sorted(set(n for n in vuln_names if n))[:50],
            "deprecated": len(dep_names),
            "deprecated_names": sorted(set(n for n in dep_names if n))[:50]}


LIMITS = [
    "lens 4 (third parties) is not covered: ask vendors for their own CBOM or PQC plan",
    "TLS logs see only traffic that crosses the sensor; host-to-host traffic elsewhere is unseen",
    "QUIC and HTTP/3 handshakes are not in ssl.log",
    "the TLS key exchange group is logged only for TLS 1.3 key shares and ECDHE; "
    "older Zeek writes post-quantum groups as unknown-<code point>, which this module maps",
    "library versions say what is possible, not what is used",
    "a CBOM is only as complete as the tool that produced it",
]


def _read(paths):
    texts, refs = [], []
    for p in paths or []:
        if not os.path.exists(p):
            sys.exit("input not found: %s" % p)
        with open(p, "rb") as f:
            raw = f.read()
        refs.append({"name": os.path.basename(p), "sha256": bl.sha256(raw), "bytes": len(raw),
                     "lines": raw.count(b"\n"), "retained": False})
        texts.append(raw.decode("utf-8", "replace"))
    return texts, refs


def observe(args):
    obs, inputs, lenses = {}, {}, []
    texts, inputs["tls_log"] = _read(args.tls_log)
    if texts:
        obs["tls_key_exchange"] = observe_tls([(t, args.format) for t in texts])
        lenses.append("negotiated")
    texts, inputs["x509_log"] = _read(args.x509_log)
    if texts:
        obs["certificates"] = observe_certs([(t, args.format) for t in texts])
    texts, inputs["wazuh_packages"] = _read(args.wazuh_packages)
    if texts:
        obs["host_libraries"] = observe_libraries(texts)
        lenses.append("possible")
    texts, inputs["cbom"] = _read(args.cbom)
    if texts:
        obs["cboms"] = [observe_cbom(t, r["name"]) for t, r in zip(texts, inputs["cbom"])]
    if "certificates" in obs or "cboms" in obs:
        lenses.append("keys_and_certs_exist")
    if "cboms" in obs:
        lenses.append("possible_in_code")
    if not lenses:
        sys.exit("give at least one of --tls-log, --x509-log, --wazuh-packages, --cbom")
    deprecated_in_use = sum(v for v in (
        obs.get("tls_key_exchange", {}).get("deprecated_sessions"),
        obs.get("certificates", {}).get("rsa_under_2048"),
        obs.get("certificates", {}).get("signed_with_md5_or_sha1"),
        sum(c.get("deprecated", 0) for c in obs.get("cboms", []))) if isinstance(v, int))
    inventory = dict(
        lens_count=len(lenses),
        certificates_inventoried="certificates" in obs,
        cbom_present=any("error" not in c for c in obs.get("cboms", [])),
        certificates_or_cbom=int("certificates" in obs or any("error" not in c for c in obs.get("cboms", []))),
        deprecated_in_use=deprecated_in_use,
        cbom_deprecated=sum(c.get("deprecated", 0) for c in obs.get("cboms", [])) if "cboms" in obs else None,
        note="inputs for the rubric rules (data-v1 4d, technology-v1 3a); deprecated_in_use counts "
             "only what the supplied lenses can see")
    return {"pqc_readiness": dict(
        present=True, lenses_covered=lenses, inventory=inventory, lens_not_covered="third parties (what you cannot see)",
        inputs={k: v for k, v in inputs.items() if v}, limits=LIMITS,
        note="observed from the org's own logs, inventory and CBOMs; org-level counts; "
             "client addresses and external destinations are never stored; NO score",
        **obs)}


def collect(args):
    obs = observe(args)
    now = bl.utcnow()
    os.makedirs(args.out_dir, exist_ok=True)
    blob_dir = os.path.join(args.out_dir, "blobs")
    os.makedirs(blob_dir, exist_ok=True)
    blob = bl.canonical({"schema": "vcri.beacon.pqc-summary/0", "observation": obs})
    blob_hash = bl.sha256(blob)
    with open(os.path.join(blob_dir, "sha256-" + blob_hash + ".json"), "wb") as f:
        f.write(blob)
    item = {
        "subcriterion": SLOT, "mode": "export",
        "source": {"tool": "pqc", "kind": "tls_x509_inventory_cbom_export",
                   "raw_sha256": blob_hash,
                   "raw_note": "the blob is the minimised summary; inputs are referenced by "
                               "hash in the observation and kept by the org, not here"},
        "provenance": {"box": args.box or "pqc", "access": "log-and-inventory-export",
                       "source_system": args.source_system},
        "observation": obs,
        "epistemic": "observed_export", "verified_by_collector": True,
        "context": [],
        "completeness": bl.completeness(obs, ["pqc_readiness"]),
        "freshness": {"collected_utc": now, "evidence_age_seconds": 0,
                      "note": "covers the log window and inventory time of the inputs"},
        "artifact_ref": "blob/sha256-" + blob_hash, "collected_utc": now,
    }
    subject = {"name": args.subject or "unknown", "scope": "pqc-readiness", "collected_utc": now}
    collector = {"name": "beacon-pqc", "version": VERSION, "platform": "any"}
    core = bl.build_package(subject, collector, [item])
    try:
        package = bl.seal_and_sign(core, sign=args.sign, home=args.home)
    except RuntimeError as e:
        sys.exit(str(e))
    out_path = os.path.join(args.out_dir, "package.json")
    with open(out_path, "w") as f:
        f.write(json.dumps(package, indent=2))

    p = obs["pqc_readiness"]
    print("Post-quantum readiness (lenses: %s; not covered: third parties)" % ", ".join(p["lenses_covered"]))
    if "tls_key_exchange" in p:
        t = p["tls_key_exchange"]
        print("  TLS: %d sessions, %d post-quantum, classical share of known %s; "
              "%d internal servers classical-only" % (
                  t["sessions"], t["pq_sessions"], t["classical_fraction_of_known"],
                  t["internal_servers_classical_only"]))
    if "certificates" in p:
        c = p["certificates"]
        print("  certificates: %d distinct, %d quantum-vulnerable, %d RSA under 2048" % (
            c["distinct_certificates"], c["quantum_vulnerable"], c["rsa_under_2048"]))
    if "host_libraries" in p:
        h = p["host_libraries"]
        print("  hosts: %d seen, OpenSSL PQ-by-default %d, OpenSSH PQ-by-default %d, %d with older libraries" % (
            h["hosts_seen"], h["openssl"]["pq_by_default"],
            h["openssh"]["mlkem_by_default"] + h["openssh"]["pq_hybrid_by_default"],
            h["hosts_with_older_libraries"]))
    for c in p.get("cboms", []):
        if "error" in c:
            print("  CBOM %s: %s" % (c["file"], c["error"]))
        else:
            print("  CBOM %s: %d algorithms, %d quantum-vulnerable, %d post-quantum" % (
                c["file"], c["algorithms"], c["quantum_vulnerable"], c["post_quantum"]))
    print("  epistemic=observed_export; NO score")
    print("  package_hash: %s -> %s" % (package["seal"]["package_hash"][:16], out_path))


def verify(args):
    with open(args.package) as f:
        pkg = json.load(f)
    blob_dir = args.blobs or os.path.join(os.path.dirname(os.path.abspath(args.package)), "blobs")
    sys.exit(0 if bl.verify_package(pkg, blob_dir=blob_dir, registry=args.registry) else 1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--tls-log", action="append")
    c.add_argument("--x509-log", action="append")
    c.add_argument("--wazuh-packages", action="append")
    c.add_argument("--cbom", action="append")
    c.add_argument("--format", choices=["auto", "zeek-tsv", "ndjson", "csv"], default="auto")
    c.add_argument("--subject")
    c.add_argument("--box")
    c.add_argument("--source-system", default="security-onion")
    c.add_argument("--sign", action="store_true")
    c.add_argument("--home", default=os.path.expanduser("~/.beacon"))
    c.add_argument("--out-dir", default="out-pqc")
    v = sub.add_parser("verify")
    v.add_argument("package")
    v.add_argument("--registry")
    v.add_argument("--blobs")
    a = ap.parse_args()
    (collect if a.cmd == "collect" else verify)(a)
