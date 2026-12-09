#!/usr/bin/env python3
"""Auditly check: a pull-request guard for infrastructure code.

Scans Terraform (`*.tf`, or a `terraform show -json` plan) and CloudFormation (JSON, and YAML when
PyYAML is installed) for the settings Auditly's SOC 2 checks flag in a live account: public S3
buckets, security groups open to the internet on admin ports, public or unencrypted databases,
unencrypted volumes, public Cloud Storage, open GCP firewalls, public Cloud SQL.

Python standard library only. Runs in YOUR CI: your code never leaves it. With an Auditly API key
(scope `ci`) it sends Auditly the findings only (rule, severity, file, line, resource, message), which
Auditly keeps as change-management evidence. With a GitHub token it comments on the pull request.

What it reads from `.tf` files: resource blocks and their literal values. Values that come from
variables, locals, functions or modules can't be known without Terraform; they are never guessed
(no finding is raised on an unknown value). For full coverage, scan the plan JSON instead
(`terraform show -json plan.out > plan.json`, then `terraform-plan: plan.json`).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field

VERSION = "1.0.2"
MARKER = "<!-- auditly-check -->"
SEVERITIES = ("critical", "high", "medium", "low")
RULES = ("IAC-S3-PUBLIC", "IAC-SG-OPEN", "IAC-RDS-PUBLIC", "IAC-RDS-UNENCRYPTED", "IAC-EBS-UNENCRYPTED", "IAC-GCS-PUBLIC",
         "IAC-GCP-FW-OPEN", "IAC-SQL-PUBLIC")
# Auditly's default `admin_ports` policy parameter (remote admin and database ports).
ADMIN_PORTS = (22, 3389, 3306, 5432, 1433, 1521, 27017, 6379, 9200, 5601, 11211, 2375, 23, 21)
OPEN_CIDRS = ("0.0.0.0/0", "::/0")
SKIP_DIRS = {".git", ".terraform", "node_modules", ".venv", "venv", "__pycache__", "cdk.out"}
MAX_FILE_BYTES = 2_000_000
MAX_FILES = 5000


class Unknown:
    """A value Terraform computes (a variable, a reference, a function call): never guessed."""

    def __repr__(self) -> str:
        return "<unknown>"


UNKNOWN = Unknown()


@dataclass
class Resource:
    kind: str  # terraform | cloudformation
    type: str
    name: str
    attrs: dict
    file: str
    line: int | None = None


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int | None
    resource: str
    message: str

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "file": self.file, "line": self.line,
                "resource": self.resource, "message": self.message}


@dataclass
class Scan:
    files: int = 0
    resources: list[Resource] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


# --- a small HCL reader ------------------------------------------------------------------------

_TOKEN = re.compile(r'''
    (?P<ws>[ \t\r]+) | (?P<nl>\n) | (?P<comment>\#[^\n]*|//[^\n]*) |
    (?P<string>"(?:[^"\\]|\\.)*") | (?P<number>-?\d+(?:\.\d+)?(?![\w.])) |
    (?P<ident>[A-Za-z_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-\*\[\]"]+)*) |
    (?P<punct>[{}\[\](),=:?<>!&|+*/%.-])
''', re.S | re.X)


_HEREDOC_START = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\n")


def _tokens(text: str):
    """Block comments and heredocs are found with str.find / one forward search each, not a
    backtracking regex: a crafted file full of unterminated `/*` or `<<EOF` can't make the scan
    quadratic. An unterminated one runs to the end of the file."""
    pos, line = 0, 1
    while pos < len(text):
        if text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            end = len(text) if end < 0 else end + 2
            line += text.count("\n", pos, end)
            pos = end
            continue
        h = _HEREDOC_START.match(text, pos)
        if h:
            close = re.compile(r"\n[ \t]*" + re.escape(h.group(1)) + r"(?=\n|$)").search(text, h.end() - 1)
            end = len(text) if close is None else close.end()
            value = text[pos:end]
            yield ("heredoc", value, line)
            line += value.count("\n")
            pos = end
            continue
        m = _TOKEN.match(text, pos)
        if m is None:
            yield ("other", text[pos], line)
            pos += 1
            continue
        kind = m.lastgroup if m.lastgroup != "tag" else "heredoc"
        if kind == "tag":
            kind = "heredoc"
        value = m.group(0)
        if kind not in ("ws", "comment"):
            if kind == "nl":
                yield ("nl", "\n", line)
            else:
                yield (kind if kind in ("string", "number", "ident", "punct", "heredoc") else "heredoc", value, line)
        line += value.count("\n")
        pos = m.end()


class _Parser:
    def __init__(self, text: str) -> None:
        self.t = [tok for tok in _tokens(text)]
        self.i = 0

    def peek(self, skip_nl: bool = True):
        j = self.i
        while skip_nl and j < len(self.t) and self.t[j][0] == "nl":
            j += 1
        return self.t[j] if j < len(self.t) else (None, None, None)

    def next(self, skip_nl: bool = True):
        while skip_nl and self.i < len(self.t) and self.t[self.i][0] == "nl":
            self.i += 1
        tok = self.t[self.i] if self.i < len(self.t) else (None, None, None)
        self.i += 1
        return tok

    def body(self) -> dict:
        """Attributes and nested blocks until the closing brace. Repeated blocks become lists."""
        out: dict = {}
        while True:
            kind, value, line = self.peek()
            if kind is None or value == "}":
                self.next()
                return out
            if kind not in ("ident", "string"):
                self.next()
                continue
            self.next()
            key = value.strip('"')
            labels = []
            while True:
                k2, v2, _ = self.peek(skip_nl=False)
                if k2 == "string":
                    self.next(skip_nl=False)
                    labels.append(v2.strip('"'))
                    continue
                break
            k2, v2, _ = self.peek(skip_nl=False)
            if v2 in ("=", ":"):
                self.next(skip_nl=False)
                out[key] = self.value()
            elif v2 == "{":
                self.next(skip_nl=False)
                block = self.body()
                block["__line__"] = line
                out.setdefault(key, []).append(block)
            else:
                self._skip_line()

    def _skip_line(self) -> None:
        depth = 0
        while self.i < len(self.t):
            kind, value, _ = self.t[self.i]
            if value in ("{", "[", "("):
                depth += 1
            elif value in ("}", "]", ")"):
                if depth == 0:
                    return
                depth -= 1
            elif kind == "nl" and depth == 0:
                self.i += 1
                return
            self.i += 1

    def value(self):
        kind, value, _ = self.peek()
        if kind == "string" and "${" not in value:
            self.next()
            if self._continues():
                self._skip_expr()
                return UNKNOWN
            return json.loads(value)
        if kind == "number":
            self.next()
            if self._continues():
                self._skip_expr()
                return UNKNOWN
            return float(value) if "." in value else int(value)
        if kind == "ident" and value in ("true", "false", "null"):
            self.next()
            if self._continues():
                self._skip_expr()
                return UNKNOWN
            return {"true": True, "false": False, "null": None}[value]
        if value == "[":
            self.next()
            items = []
            while True:
                k2, v2, _ = self.peek()
                if v2 == "]":
                    self.next()
                    break
                if k2 is None:
                    break
                if v2 == ",":
                    self.next()
                    continue
                items.append(self.value())
            return UNKNOWN if self._continues() and self._skip_expr() is None else items
        if value == "{":
            self.next()
            obj = self.body()
            obj.pop("__line__", None)
            return {k: (v[0] if isinstance(v, list) and len(v) == 1 and isinstance(v[0], dict) else v) for k, v in obj.items()}
        self._skip_expr()
        return UNKNOWN

    def _continues(self) -> bool:
        kind, value, _ = self.peek(skip_nl=False)
        return kind == "punct" and value not in (",", "]", "}", ")")

    def _skip_expr(self) -> None:
        depth = 0
        while self.i < len(self.t):
            kind, value, _ = self.t[self.i]
            if value in ("{", "[", "("):
                depth += 1
            elif value in ("}", "]", ")"):
                if depth == 0:
                    return None
                depth -= 1
            elif depth == 0 and (kind == "nl" or value == ","):
                return None
            self.i += 1
        return None


def parse_tf(text: str, path: str) -> list[Resource]:
    p = _Parser(text)
    out = []
    while p.i < len(p.t):
        kind, value, line = p.next()
        if kind is None:
            break
        if kind == "ident" and value == "resource":
            k1, rtype, _ = p.next(skip_nl=False)
            k2, rname, _ = p.next(skip_nl=False)
            k3, brace, _ = p.next(skip_nl=False)
            if k1 == "string" and k2 == "string" and brace == "{":
                attrs = p.body()
                out.append(Resource("terraform", rtype.strip('"'), rname.strip('"'), attrs, path, line))
    return out


def parse_plan(data: dict, path: str) -> list[Resource]:
    out = []
    for rc in data.get("resource_changes") or []:
        change = rc.get("change") or {}
        if change.get("actions") == ["delete"]:
            continue
        after = change.get("after") or {}
        unknown = change.get("after_unknown") or {}
        attrs = {k: (UNKNOWN if unknown.get(k) is True else v) for k, v in after.items()}
        out.append(Resource("terraform", rc.get("type", ""), rc.get("address", rc.get("name", "")), attrs, path, None))
    return out


def _cfn_line(text: str, logical_id: str) -> int | None:
    for n, line in enumerate(text.splitlines(), 1):
        if re.match(rf'\s*"?{re.escape(logical_id)}"?\s*:', line):
            return n
    return None


def parse_cfn(data: dict, path: str, text: str) -> list[Resource]:
    out = []
    for logical_id, res in (data.get("Resources") or {}).items():
        if isinstance(res, dict) and isinstance(res.get("Type"), str):
            props = res.get("Properties") or {}
            out.append(Resource("cloudformation", res["Type"], logical_id, props if isinstance(props, dict) else {},
                                path, _cfn_line(text, logical_id)))
    return out


def _yaml_loader():
    try:
        import yaml  # type: ignore
    except ImportError:
        return None

    class Loader(yaml.SafeLoader):
        pass

    def intrinsic(loader, suffix, node):
        return UNKNOWN  # !Ref, !Sub, !GetAtt…: computed by CloudFormation

    Loader.add_multi_constructor("!", intrinsic)
    return lambda text: yaml.load(text, Loader=Loader)  # noqa: S506 — SafeLoader subclass


# --- rules -------------------------------------------------------------------------------------


def _val(attrs: dict, *keys, default=None):
    cur = attrs
    for k in keys:
        if isinstance(cur, list):
            cur = cur[0] if cur else None
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k, default)
    return cur


def _blocks(attrs: dict, key: str) -> list[dict]:
    v = attrs.get(key)
    if isinstance(v, dict):
        return [v]
    return [b for b in v if isinstance(b, dict)] if isinstance(v, list) else []


def _is_true(v) -> bool:
    return v is True or (isinstance(v, str) and v.lower() == "true")


def _is_false(v) -> bool:
    return v is False or (isinstance(v, str) and v.lower() == "false")


def _ports_hit(from_port, to_port, protocol, ports=ADMIN_PORTS) -> list[int] | None:
    """Admin ports a rule opens; [] for none; None when unknown."""
    proto = str(protocol).lower() if protocol is not None and protocol is not UNKNOWN else None
    if proto in ("-1", "all"):
        return list(ports)
    if protocol is UNKNOWN or from_port is UNKNOWN or to_port is UNKNOWN:
        return None
    try:
        lo, hi = int(from_port), int(to_port)
    except (TypeError, ValueError):
        return None
    if lo == -1 or (lo == 0 and hi in (0, 65535) and proto in ("tcp", "6", "udp", "17")):
        return list(ports) if hi in (-1, 65535) else [p for p in ports if lo <= p <= hi]
    return [p for p in ports if lo <= p <= hi]


def _cidr_list(v) -> list:
    return [c for c in v if isinstance(c, str)] if isinstance(v, list) else []


def _open(cidrs) -> bool:
    if isinstance(cidrs, str):
        cidrs = [cidrs]
    return isinstance(cidrs, list) and any(c in OPEN_CIDRS for c in cidrs if isinstance(c, str))


def evaluate(r: Resource) -> list[Finding]:
    f: list[Finding] = []
    label = f"{r.type}.{r.name}" if r.kind == "terraform" and not r.name.startswith(r.type) else r.name
    a = r.attrs

    def add(rule, sev, message):
        f.append(Finding(rule, sev, r.file, r.line, label, message))

    t = r.type
    # S3 public access
    if t in ("aws_s3_bucket", "aws_s3_bucket_acl") and a.get("acl") in ("public-read", "public-read-write"):
        add("IAC-S3-PUBLIC", "critical", f"S3 bucket ACL is {a['acl']}: anyone on the internet can read the bucket.")
    if t == "aws_s3_bucket_public_access_block":
        off = [k for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
               if _is_false(a.get(k))]
        if off:
            add("IAC-S3-PUBLIC", "critical", f"Public access block turns off {', '.join(off)}.")
    if t == "AWS::S3::Bucket":
        if a.get("AccessControl") in ("PublicRead", "PublicReadWrite"):
            add("IAC-S3-PUBLIC", "critical", f"AccessControl is {a['AccessControl']}: the bucket is public.")
        pab = a.get("PublicAccessBlockConfiguration")
        if isinstance(pab, dict):
            off = [k for k in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")
                   if _is_false(pab.get(k))]
            if off:
                add("IAC-S3-PUBLIC", "critical", f"PublicAccessBlockConfiguration turns off {', '.join(off)}.")
    # Security groups
    sg_rules: list[tuple] = []
    if t == "aws_security_group":
        for b in _blocks(a, "ingress"):
            sg_rules.append((b.get("from_port"), b.get("to_port"), b.get("protocol"),
                             _cidr_list(b.get("cidr_blocks")) + _cidr_list(b.get("ipv6_cidr_blocks"))))
    if t == "aws_security_group_rule" and a.get("type") == "ingress":
        sg_rules.append((a.get("from_port"), a.get("to_port"), a.get("protocol"),
                         _cidr_list(a.get("cidr_blocks")) + _cidr_list(a.get("ipv6_cidr_blocks"))))
    if t == "aws_vpc_security_group_ingress_rule":
        sg_rules.append((a.get("from_port", -1), a.get("to_port", -1), a.get("ip_protocol"),
                         [c for c in (a.get("cidr_ipv4"), a.get("cidr_ipv6")) if isinstance(c, str)]))
    if t in ("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress"):
        entries = a.get("SecurityGroupIngress") if t == "AWS::EC2::SecurityGroup" else [a]
        for e in entries if isinstance(entries, list) else []:
            if isinstance(e, dict):
                sg_rules.append((e.get("FromPort", -1), e.get("ToPort", -1), e.get("IpProtocol"),
                                 [c for c in (e.get("CidrIp"), e.get("CidrIpv6")) if isinstance(c, str)]))
    for lo, hi, proto, cidrs in sg_rules:
        if not _open(cidrs):
            continue
        hit = _ports_hit(lo, hi, proto)
        if hit:
            shown = "all ports" if len(hit) == len(ADMIN_PORTS) else "port " + ", ".join(map(str, hit[:6]))
            add("IAC-SG-OPEN", "high", f"Ingress from the internet ({', '.join(c for c in cidrs if c in OPEN_CIDRS)}) to {shown}.")
    # RDS
    if t in ("aws_db_instance", "aws_rds_cluster_instance") and _is_true(a.get("publicly_accessible")):
        add("IAC-RDS-PUBLIC", "critical", "publicly_accessible = true: the database gets a public address.")
    if t == "AWS::RDS::DBInstance" and _is_true(a.get("PubliclyAccessible")):
        add("IAC-RDS-PUBLIC", "critical", "PubliclyAccessible: true: the database gets a public address.")
    if t == "aws_db_instance" and a.get("storage_encrypted") is not UNKNOWN and not _is_true(a.get("storage_encrypted")) \
            and not a.get("replicate_source_db"):
        add("IAC-RDS-UNENCRYPTED", "high", "storage_encrypted isn't true: the database is stored unencrypted.")
    if t == "aws_rds_cluster" and a.get("storage_encrypted") is not UNKNOWN and not _is_true(a.get("storage_encrypted")) \
            and a.get("engine_mode") != "serverless":
        add("IAC-RDS-UNENCRYPTED", "high", "storage_encrypted isn't true: the cluster is stored unencrypted.")
    if t == "AWS::RDS::DBInstance" and not a.get("DBClusterIdentifier") and not a.get("SourceDBInstanceIdentifier") \
            and a.get("StorageEncrypted") is not UNKNOWN and not _is_true(a.get("StorageEncrypted")):
        add("IAC-RDS-UNENCRYPTED", "high", "StorageEncrypted isn't true: the database is stored unencrypted.")
    if t == "AWS::RDS::DBCluster" and a.get("StorageEncrypted") is not UNKNOWN and not _is_true(a.get("StorageEncrypted")) \
            and a.get("EngineMode") != "serverless":
        add("IAC-RDS-UNENCRYPTED", "high", "StorageEncrypted isn't true: the cluster is stored unencrypted.")
    # EBS
    if t == "aws_ebs_volume" and a.get("encrypted") is not UNKNOWN and not _is_true(a.get("encrypted")):
        add("IAC-EBS-UNENCRYPTED", "medium", "encrypted isn't true: the volume is stored unencrypted "
                                             "(unless EBS encryption by default is on in the account).")
    if t == "AWS::EC2::Volume" and a.get("Encrypted") is not UNKNOWN and not _is_true(a.get("Encrypted")):
        add("IAC-EBS-UNENCRYPTED", "medium", "Encrypted isn't true: the volume is stored unencrypted "
                                             "(unless EBS encryption by default is on in the account).")
    # GCS
    public_members = ("allUsers", "allAuthenticatedUsers")
    if t == "google_storage_bucket_iam_member" and a.get("member") in public_members:
        add("IAC-GCS-PUBLIC", "critical", f"Bucket access granted to {a['member']}.")
    if t == "google_storage_bucket_iam_binding" and isinstance(a.get("members"), list) and \
            any(m in public_members for m in a["members"]):
        add("IAC-GCS-PUBLIC", "critical", "Bucket access granted to allUsers or allAuthenticatedUsers.")
    if t in ("google_storage_bucket_access_control", "google_storage_default_object_access_control") and \
            a.get("entity") in public_members:
        add("IAC-GCS-PUBLIC", "critical", f"Bucket access granted to {a['entity']}.")
    # GCP firewall
    if t == "google_compute_firewall" and str(a.get("direction", "INGRESS")).upper() == "INGRESS" and \
            _open(a.get("source_ranges")) and not _is_true(a.get("disabled")):
        hit: list[int] = []
        for b in _blocks(a, "allow"):
            proto = b.get("protocol")
            ports = b.get("ports")
            if str(proto).lower() == "all" or (proto in ("tcp", "udp") and not ports):
                hit = list(ADMIN_PORTS)
                break
            for spec in ports if isinstance(ports, list) else []:
                if isinstance(spec, str | int):
                    lo, _, hi = str(spec).partition("-")
                    if lo.isdigit():
                        hit += [p for p in ADMIN_PORTS if int(lo) <= p <= int(hi or lo)]
        if hit:
            add("IAC-GCP-FW-OPEN", "high", "Firewall allows the internet (0.0.0.0/0) to "
                + ("all ports." if len(set(hit)) == len(ADMIN_PORTS) else "port " + ", ".join(map(str, sorted(set(hit))[:6])) + "."))
    # Cloud SQL
    if t == "google_sql_database_instance":
        ipc = _val(a, "settings", "ip_configuration")
        nets = []
        for blk in ([ipc] if isinstance(ipc, dict) else ipc if isinstance(ipc, list) else []):
            if isinstance(blk, dict):
                nets += _blocks(blk, "authorized_networks")
        if any(n.get("value") in OPEN_CIDRS for n in nets):
            add("IAC-SQL-PUBLIC", "critical", "Cloud SQL accepts connections from any address (authorized network 0.0.0.0/0).")
    return f


# --- files ---------------------------------------------------------------------------------------


def _inside_workspace(path: str) -> bool:
    """Not a symlink, and really inside the checkout: a pull request could otherwise add a link to
    a file on the runner (credentials, the event payload) and have its values printed in the PR
    comment."""
    if os.path.islink(path):
        return False
    workspace = os.environ.get("GITHUB_WORKSPACE")
    if not workspace:  # run by hand outside Actions: any path you name, but still no links
        return True
    base, real = os.path.realpath(workspace), os.path.realpath(path)
    return real == base or real.startswith(base + os.sep)


def _walk(paths: list[str]):
    seen = 0
    for root in paths:
        if not _inside_workspace(root):
            continue
        if os.path.isfile(root):
            yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root):  # never follows directory links
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                seen += 1
                if seen > MAX_FILES:
                    return
                path = os.path.join(dirpath, name)
                if _inside_workspace(path):
                    yield path


def scan_paths(paths: list[str], plan: str | None = None, exclude: list[str] | None = None) -> Scan:
    out = Scan()
    load_yaml = _yaml_loader()
    exclude = exclude or []
    for path in _walk(paths):
        rel = os.path.relpath(path)
        if any(fnmatch.fnmatch(rel, pat) for pat in exclude):
            continue
        lower = path.lower()
        if not lower.endswith((".tf", ".json", ".yaml", ".yml", ".template")):
            continue
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                out.skipped.append(f"{rel} (larger than 2 MB)")
                continue
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError):
            out.skipped.append(f"{rel} (unreadable)")
            continue
        if lower.endswith(".tf"):
            out.resources += parse_tf(text, rel)
            out.files += 1
            continue
        if "AWSTemplateFormatVersion" not in text and "AWS::" not in text and '"resource_changes"' not in text:
            continue
        if lower.endswith(".json") or (lower.endswith(".template") and text.lstrip().startswith("{")):
            try:
                data = json.loads(text)
            except ValueError:
                out.skipped.append(f"{rel} (not valid JSON)")
                continue
            if isinstance(data, dict) and "resource_changes" in data:
                out.resources += parse_plan(data, rel)
            elif isinstance(data, dict):
                out.resources += parse_cfn(data, rel, text)
            out.files += 1
            continue
        if load_yaml is None:
            out.skipped.append(f"{rel} (YAML CloudFormation: install PyYAML to scan it)")
            continue
        try:
            data = load_yaml(text)
        except Exception:  # noqa: BLE001 — a template we can't read is listed, never fatal
            out.skipped.append(f"{rel} (not valid YAML)")
            continue
        if isinstance(data, dict):
            out.resources += parse_cfn(data, rel, text)
            out.files += 1
    if plan:
        try:
            with open(plan, encoding="utf-8") as fh:
                out.resources += parse_plan(json.load(fh), os.path.relpath(plan))
            out.files += 1
        except (OSError, ValueError):
            out.skipped.append(f"{plan} (the Terraform plan JSON couldn't be read)")
    return out


def findings_for(scan: Scan) -> list[Finding]:
    out = [f for r in scan.resources for f in evaluate(r)]
    out.sort(key=lambda f: (SEVERITIES.index(f.severity), f.file, f.line or 0, f.rule))
    return out


def failed(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    bar = SEVERITIES.index(fail_on)
    return any(SEVERITIES.index(f.severity) <= bar for f in findings)


def _cell(text) -> str:
    """Text from the repository (file and resource names, messages) made safe for one table cell:
    no line breaks, pipes, backticks, HTML or @mentions can change the comment around it."""
    t = "".join(ch for ch in str(text or "") if ch >= " " or ch == "\t").replace("\t", " ")
    t = t.replace("|", "/").replace("`", "'").replace("<", "&lt;").replace(">", "&gt;").replace("@", "@\u200b")
    return t[:300]


def markdown(scan: Scan, findings: list[Finding], fail_on: str) -> str:
    lines = [MARKER, "### Auditly check: infrastructure code", ""]
    if not findings:
        lines.append(f"No issues found by Auditly's infrastructure-as-code checks ({len(RULES)} rules) in {scan.files} file(s). "
                     "This is not a full SOC 2 check.")
    else:
        counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
        lines.append(", ".join(f"**{n} {s}**" for s, n in counts.items() if n) + f" in {scan.files} file(s)"
                     + (f"; this check fails at **{fail_on}** or above." if fail_on != "never" else "."))
        lines += ["", "| Severity | Rule | Where | Resource | Problem |", "|---|---|---|---|---|"]
        for f in findings[:50]:
            where = f"`{_cell(f.file)}`" + (f" line {int(f.line)}" if f.line else "")
            lines.append(f"| {f.severity} | {f.rule} | {where} | `{_cell(f.resource)}` | {_cell(f.message)} |")
        if len(findings) > 50:
            lines.append(f"| | | | | and {len(findings) - 50} more |")
    if scan.skipped:
        lines += ["", "<details><summary>Not scanned</summary>", "", *[f"- {_cell(s)}" for s in scan.skipped[:30]], "</details>"]
    lines += ["", "_Values from variables, locals or modules aren't resolved in `.tf` files; scan the plan JSON for those._"]
    return "\n".join(lines)


# --- GitHub and Auditly ------------------------------------------------------------------------


def _request(method: str, url: str, token: str, body: dict | None = None, auth: str = "Bearer") -> tuple[int, object]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"{auth} {token}", "Accept": "application/json", "Content-Type": "application/json",
        "User-Agent": f"auditly-check/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 — fixed https hosts
            raw = resp.read(1_000_000)
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, ValueError):
        return 0, None


def comment(markdown_body: str, env: dict) -> str:
    token, repo, event_path = env.get("GITHUB_TOKEN"), env.get("GITHUB_REPOSITORY"), env.get("GITHUB_EVENT_PATH")
    if not (token and repo and event_path):
        return "no token or event: comment skipped"
    try:
        with open(event_path, encoding="utf-8") as fh:
            number = (json.load(fh).get("pull_request") or {}).get("number")
    except (OSError, ValueError):
        number = None
    if not number:
        return "not a pull request: comment skipped"
    api = env.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    status, existing = _request("GET", f"{api}/repos/{repo}/issues/{number}/comments?per_page=100", token)
    # Only a comment a bot wrote that STARTS with our marker is ours to update: anyone can paste the
    # marker into a comment of their own.
    mine = next((c for c in existing or [] if isinstance(c, dict) and str(c.get("body", "")).startswith(MARKER)
                 and ((c.get("user") or {}).get("type") == "Bot")), None)
    if mine:
        status, _ = _request("PATCH", f"{api}/repos/{repo}/issues/comments/{mine['id']}", token, {"body": markdown_body})
    else:
        status, _ = _request("POST", f"{api}/repos/{repo}/issues/{number}/comments", token, {"body": markdown_body})
    return f"comment: HTTP {status}"


def report(findings: list[Finding], scan: Scan, fail_on: str, env: dict, api_key: str, api_url: str) -> str:
    sha = env.get("GITHUB_SHA", "")
    pr = None
    try:
        with open(env.get("GITHUB_EVENT_PATH", ""), encoding="utf-8") as fh:
            event = json.load(fh)
            pr = (event.get("pull_request") or {}).get("number")
            sha = ((event.get("pull_request") or {}).get("head") or {}).get("sha") or sha
    except (OSError, ValueError):
        pass
    run_url = None
    if env.get("GITHUB_SERVER_URL") and env.get("GITHUB_REPOSITORY") and env.get("GITHUB_RUN_ID"):
        run_url = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
    body = {"repository": env.get("GITHUB_REPOSITORY", ""), "pull_request": pr, "commit_sha": sha,
            "ref": env.get("GITHUB_HEAD_REF") or env.get("GITHUB_REF"), "run_url": run_url, "scanner_version": VERSION,
            "files_scanned": scan.files, "fail_on": fail_on, "findings": [f.as_dict() for f in findings[:500]]}
    if not api_url.startswith("https://"):
        return "Auditly URL must be https://: not sent"
    status, _ = _request("POST", api_url.rstrip("/") + "/v1/ci/scans", api_key, body)
    return f"sent to Auditly: HTTP {status}"


def main(argv: list[str] | None = None, env: dict | None = None) -> int:
    env = dict(os.environ if env is None else env)
    paths = [p for p in re.split(r"[\s,]+", env.get("INPUT_PATHS", ".").strip()) if p] or ["."]
    plan = env.get("INPUT_TERRAFORM_PLAN") or None
    fail_on = (env.get("INPUT_FAIL_ON") or "high").lower()
    if fail_on not in ("critical", "high", "medium", "never"):
        print(f"fail-on must be critical, high, medium or never (got {fail_on})", file=sys.stderr)
        return 2
    exclude = [p for p in re.split(r"[\s,]+", env.get("INPUT_EXCLUDE", "").strip()) if p]
    scan = scan_paths(paths, plan, exclude)
    findings = findings_for(scan)
    md = markdown(scan, findings, fail_on)
    print(md)
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    if (env.get("INPUT_COMMENT") or "true").lower() == "true":
        print(comment(md, env))
    if env.get("INPUT_API_KEY"):
        print(report(findings, scan, fail_on, env, env["INPUT_API_KEY"],
                     env.get("INPUT_API_URL") or "https://api.auditly.logethos.com"))
    return 1 if failed(findings, fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
