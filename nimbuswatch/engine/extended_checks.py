"""Extended CIS AWS v7.1.0 / AWS FSBP checks (rules NW-AWS-*-003+ and the KMS/Config/GuardDuty rules).

Each check is a generator registered against a rule ID. It receives a ScanContext (lazy,
per-scan cached AWS lookups) and yields CheckResult objects — one per evaluated resource.
The scanner turns results into findings with the rule's metadata, so YAML stays the single
source for titles, CVSS vectors, CIS/FSBP mappings and remediation text.

All calls are read-only and covered by the AWS managed `SecurityAudit` policy.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

ADMIN_PORT_RDP = 3389
KEY_MAX_AGE_DAYS = 90
PASSWORD_MIN_LENGTH = 14
PASSWORD_REUSE_MIN = 24
RDS_MIN_BACKUP_DAYS = 7


@dataclass
class CheckResult:
    resource_id: str
    resource_arn: str
    status: str  # "PASS" | "FAIL"
    details: Dict[str, Any] = field(default_factory=dict)
    placeholders: Dict[str, str] = field(default_factory=dict)  # <name> → value in remediation_cli


CheckFn = Callable[["ScanContext"], Iterable[CheckResult]]
CHECKS: Dict[str, CheckFn] = {}


def check(rule_id: str):
    def register(fn: CheckFn) -> CheckFn:
        CHECKS[rule_id] = fn
        return fn

    return register


def error_code(exc: Exception) -> Optional[str]:
    return exc.response.get("Error", {}).get("Code") if isinstance(exc, ClientError) else None


# ----------------------------------------------------------------------------
# Scan context: lazy, cached lookups shared by all checks in one scan
# ----------------------------------------------------------------------------
class ScanContext:
    def __init__(self, clients, region: str):
        self.clients = clients
        self.region = region

    def client(self, service: str, region_name: Optional[str] = None):
        return self.clients.get_client(service, region_name=region_name)

    def _paginate(self, service: str, op: str, key: str, **kwargs) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for page in self.client(service).get_paginator(op).paginate(**kwargs):
            out.extend(page.get(key, []))
        return out

    @cached_property
    def account_id(self) -> str:
        return self.client("sts").get_caller_identity()["Account"]

    @cached_property
    def iam_users(self) -> List[Dict[str, Any]]:
        return self._paginate("iam", "list_users", "Users")

    @cached_property
    def buckets(self) -> List[Dict[str, Any]]:
        return self.client("s3").list_buckets().get("Buckets", [])

    def s3_for_bucket(self, bucket: str):
        """S3 client in the bucket's own region (avoids PermanentRedirect on cross-region buckets)."""
        s3 = self.client("s3")
        try:
            loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
            if loc:
                return self.client("s3", region_name="eu-west-1" if loc == "EU" else loc)
        except Exception:  # noqa: BLE001 — fall back to the default client
            pass
        return s3

    @cached_property
    def security_groups(self) -> List[Dict[str, Any]]:
        return self._paginate("ec2", "describe_security_groups", "SecurityGroups")

    @cached_property
    def instances(self) -> List[Dict[str, Any]]:
        reservations = self._paginate("ec2", "describe_instances", "Reservations")
        return [
            i
            for r in reservations
            for i in r.get("Instances", [])
            if i.get("State", {}).get("Name") not in ("terminated", "shutting-down")
        ]

    @cached_property
    def vpcs(self) -> List[Dict[str, Any]]:
        return self._paginate("ec2", "describe_vpcs", "Vpcs")

    @cached_property
    def trails(self) -> List[Dict[str, Any]]:
        return self.client("cloudtrail").describe_trails().get("trailList", [])

    @cached_property
    def db_instances(self) -> List[Dict[str, Any]]:
        return self._paginate("rds", "describe_db_instances", "DBInstances")


def name_tag(resource: Dict[str, Any], fallback: str) -> str:
    for tag in resource.get("Tags", []) or []:
        if tag.get("Key") == "Name" and tag.get("Value"):
            return tag["Value"]
    return fallback


def none_found(resource_id: str, message: str, arn: str = "arn:aws:::none") -> CheckResult:
    """Placeholder PASS when there is nothing of this type to evaluate (matches the legacy scanner)."""
    return CheckResult(resource_id, arn, "PASS", {"message": message})


# ----------------------------------------------------------------------------
# IAM
# ----------------------------------------------------------------------------
@check("NW-AWS-IAM-003")
def root_access_keys(ctx: ScanContext) -> Iterator[CheckResult]:
    summary = ctx.client("iam").get_account_summary().get("SummaryMap", {})
    present = summary.get("AccountAccessKeysPresent", 0)
    yield CheckResult(
        "root-account",
        "arn:aws:iam:::root",
        "FAIL" if present else "PASS",
        {"AccountAccessKeysPresent": present},
    )


def _password_policy(ctx: ScanContext) -> Optional[Dict[str, Any]]:
    try:
        return ctx.client("iam").get_account_password_policy().get("PasswordPolicy", {})
    except ClientError as e:
        if error_code(e) == "NoSuchEntity":
            return None
        raise


@check("NW-AWS-IAM-004")
def password_min_length(ctx: ScanContext) -> Iterator[CheckResult]:
    policy = _password_policy(ctx)
    length = (policy or {}).get("MinimumPasswordLength", 0)
    yield CheckResult(
        "account-password-policy",
        f"arn:aws:iam::{ctx.account_id}:account-password-policy",
        "PASS" if length >= PASSWORD_MIN_LENGTH else "FAIL",
        {"MinimumPasswordLength": length, "required": PASSWORD_MIN_LENGTH}
        if policy is not None
        else {"reason": "No account password policy is configured (AWS default allows 8 characters)"},
    )


@check("NW-AWS-IAM-005")
def password_reuse(ctx: ScanContext) -> Iterator[CheckResult]:
    policy = _password_policy(ctx)
    reuse = (policy or {}).get("PasswordReusePrevention", 0)
    yield CheckResult(
        "account-password-policy",
        f"arn:aws:iam::{ctx.account_id}:account-password-policy",
        "PASS" if reuse >= PASSWORD_REUSE_MIN else "FAIL",
        {"PasswordReusePrevention": reuse, "required": PASSWORD_REUSE_MIN}
        if policy is not None
        else {"reason": "No account password policy is configured"},
    )


@check("NW-AWS-IAM-006")
def console_user_mfa(ctx: ScanContext) -> Iterator[CheckResult]:
    iam = ctx.client("iam")
    evaluated = 0
    for user in ctx.iam_users:
        name = user["UserName"]
        try:
            iam.get_login_profile(UserName=name)
        except ClientError as e:
            if error_code(e) == "NoSuchEntity":
                continue  # no console password → control does not apply
            raise
        evaluated += 1
        mfa = iam.list_mfa_devices(UserName=name).get("MFADevices", [])
        yield CheckResult(
            name,
            user["Arn"],
            "PASS" if mfa else "FAIL",
            {"console_access": True, "mfa_devices": len(mfa)},
            {"user_name": name},
        )
    if not evaluated:
        yield none_found("no-console-users", "No IAM users have a console password", f"arn:aws:iam::{ctx.account_id}:user/*")


def key_age_days(created: Any, now: Optional[datetime] = None) -> int:
    now = now or datetime.now(timezone.utc)
    if isinstance(created, str):
        created = datetime.fromisoformat(created.replace("Z", "+00:00"))
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return (now - created).days


@check("NW-AWS-IAM-007")
def access_key_rotation(ctx: ScanContext) -> Iterator[CheckResult]:
    iam = ctx.client("iam")
    evaluated = 0
    for user in ctx.iam_users:
        name = user["UserName"]
        for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
            if key.get("Status") != "Active":
                continue
            evaluated += 1
            age = key_age_days(key["CreateDate"])
            key_id = key["AccessKeyId"]
            yield CheckResult(
                f"{name} ({key_id[-4:]})",
                user["Arn"],
                "PASS" if age <= KEY_MAX_AGE_DAYS else "FAIL",
                {"access_key_id": key_id, "age_days": age, "max_age_days": KEY_MAX_AGE_DAYS},
                {"user_name": name, "access_key_id": key_id},
            )
    if not evaluated:
        yield none_found("no-active-access-keys", "No active IAM user access keys", f"arn:aws:iam::{ctx.account_id}:user/*")


@check("NW-AWS-IAM-008")
def user_direct_policies(ctx: ScanContext) -> Iterator[CheckResult]:
    iam = ctx.client("iam")
    if not ctx.iam_users:
        yield none_found("no-iam-users", "No IAM users in the account", f"arn:aws:iam::{ctx.account_id}:user/*")
        return
    for user in ctx.iam_users:
        name = user["UserName"]
        attached = [p["PolicyArn"] for p in iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", [])]
        inline = iam.list_user_policies(UserName=name).get("PolicyNames", [])
        yield CheckResult(
            name,
            user["Arn"],
            "FAIL" if attached or inline else "PASS",
            {"attached_policies": attached, "inline_policies": inline},
            {"user_name": name, "policy_arn": attached[0] if attached else "<policy_arn>"},
        )


# ----------------------------------------------------------------------------
# S3
# ----------------------------------------------------------------------------
def _as_list(v: Any) -> List[Any]:
    return v if isinstance(v, list) else [v]


def denies_insecure_transport(policy: Dict[str, Any]) -> bool:
    """True if any Deny statement for all principals blocks requests with aws:SecureTransport=false."""
    for stmt in _as_list(policy.get("Statement", [])):
        if stmt.get("Effect") != "Deny":
            continue
        principal = stmt.get("Principal")
        if not (principal == "*" or (isinstance(principal, dict) and "*" in _as_list(principal.get("AWS")))):
            continue
        actions = [a.lower() for a in _as_list(stmt.get("Action", []))]
        if not ({"s3:*", "*"} & set(actions)):
            continue
        cond = stmt.get("Condition", {}) or {}
        for operator in ("Bool", "BoolIfExists"):
            value = (cond.get(operator) or {}).get("aws:SecureTransport")
            if str(value).lower() == "false":
                return True
    return False


@check("NW-AWS-S3-003")
def bucket_requires_tls(ctx: ScanContext) -> Iterator[CheckResult]:
    if not ctx.buckets:
        yield none_found("no-s3-buckets-in-account", "No S3 buckets provisioned in this account")
        return
    for bucket in ctx.buckets:
        name = bucket["Name"]
        s3 = ctx.s3_for_bucket(name)
        try:
            policy = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
            ok = denies_insecure_transport(policy)
            details = {"denies_http": ok}
        except ClientError as e:
            if error_code(e) != "NoSuchBucketPolicy":
                raise
            ok, details = False, {"reason": "No bucket policy, so HTTP requests are not denied"}
        yield CheckResult(name, f"arn:aws:s3:::{name}", "PASS" if ok else "FAIL", details, {"bucket_name": name})


@check("NW-AWS-S3-004")
def account_public_access_block(ctx: ScanContext) -> Iterator[CheckResult]:
    acct = ctx.account_id
    try:
        cfg = ctx.client("s3control").get_public_access_block(AccountId=acct).get("PublicAccessBlockConfiguration", {})
        flags = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        ok = all(cfg.get(f) is True for f in flags)
        details: Dict[str, Any] = dict(cfg)
    except ClientError as e:
        if error_code(e) != "NoSuchPublicAccessBlockConfiguration":
            raise
        ok, details = False, {"reason": "No account-level Block Public Access configuration"}
    yield CheckResult(f"account-{acct}", f"arn:aws:s3:::account/{acct}", "PASS" if ok else "FAIL", details, {"account_id": acct})


def _bucket_logging(ctx: ScanContext, bucket: str) -> Optional[Dict[str, Any]]:
    return ctx.s3_for_bucket(bucket).get_bucket_logging(Bucket=bucket).get("LoggingEnabled")


@check("NW-AWS-S3-005")
def bucket_access_logging(ctx: ScanContext) -> Iterator[CheckResult]:
    if not ctx.buckets:
        yield none_found("no-s3-buckets-in-account", "No S3 buckets provisioned in this account")
        return
    for bucket in ctx.buckets:
        name = bucket["Name"]
        logging_cfg = _bucket_logging(ctx, name)
        yield CheckResult(
            name,
            f"arn:aws:s3:::{name}",
            "PASS" if logging_cfg else "FAIL",
            {"LoggingEnabled": logging_cfg} if logging_cfg else {"reason": "Server access logging is not configured"},
            {"bucket_name": name},
        )


# ----------------------------------------------------------------------------
# EC2 / VPC
# ----------------------------------------------------------------------------
def open_to_world(sg: Dict[str, Any], port: int) -> List[Dict[str, Any]]:
    """Ingress rules exposing `port` to 0.0.0.0/0 or ::/0 (all-traffic rules included)."""
    hits = []
    for perm in sg.get("IpPermissions", []):
        proto = perm.get("IpProtocol", "")
        lo, hi = perm.get("FromPort"), perm.get("ToPort")
        applies = proto == "-1" or (proto in ("tcp", "6") and lo is not None and hi is not None and lo <= port <= hi)
        if not applies:
            continue
        for r in perm.get("IpRanges", []):
            if r.get("CidrIp") == "0.0.0.0/0":
                hits.append({"cidr": "0.0.0.0/0", "protocol": proto, "from_port": lo, "to_port": hi})
        for r in perm.get("Ipv6Ranges", []):
            if r.get("CidrIpv6") == "::/0":
                hits.append({"cidr": "::/0", "protocol": proto, "from_port": lo, "to_port": hi})
    return hits


@check("NW-AWS-EC2-003")
def open_rdp(ctx: ScanContext) -> Iterator[CheckResult]:
    if not ctx.security_groups:
        yield none_found("no-security-groups-in-region", "No security groups found in region")
        return
    for sg in ctx.security_groups:
        hits = open_to_world(sg, ADMIN_PORT_RDP)
        gid = sg["GroupId"]
        yield CheckResult(
            sg.get("GroupName", gid),
            f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:security-group/{gid}",
            "FAIL" if hits else "PASS",
            {"group_id": gid, "vpc_id": sg.get("VpcId"), "open_ingress": hits},
            {"group_id": gid},
        )


@check("NW-AWS-EC2-004")
def default_sg_restricted(ctx: ScanContext) -> Iterator[CheckResult]:
    defaults = [sg for sg in ctx.security_groups if sg.get("GroupName") == "default"]
    if not defaults:
        yield none_found("no-default-security-groups", "No VPC default security groups in region")
        return
    for sg in defaults:
        gid = sg["GroupId"]
        ingress, egress = len(sg.get("IpPermissions", [])), len(sg.get("IpPermissionsEgress", []))
        yield CheckResult(
            f"default ({sg.get('VpcId', gid)})",
            f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:security-group/{gid}",
            "FAIL" if ingress or egress else "PASS",
            {"group_id": gid, "vpc_id": sg.get("VpcId"), "ingress_rules": ingress, "egress_rules": egress},
            {"group_id": gid},
        )


@check("NW-AWS-EC2-005")
def imdsv2_required(ctx: ScanContext) -> Iterator[CheckResult]:
    if not ctx.instances:
        yield none_found("no-ec2-instances-in-region", "No running or stopped EC2 instances in region")
        return
    for inst in ctx.instances:
        iid = inst["InstanceId"]
        meta = inst.get("MetadataOptions", {}) or {}
        disabled = meta.get("HttpEndpoint") == "disabled"
        ok = disabled or meta.get("HttpTokens") == "required"
        yield CheckResult(
            name_tag(inst, iid),
            f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:instance/{iid}",
            "PASS" if ok else "FAIL",
            {"instance_id": iid, "HttpTokens": meta.get("HttpTokens"), "HttpEndpoint": meta.get("HttpEndpoint")},
            {"instance_id": iid},
        )


@check("NW-AWS-EC2-006")
def vpc_flow_logs(ctx: ScanContext) -> Iterator[CheckResult]:
    if not ctx.vpcs:
        yield none_found("no-vpcs-in-region", "No VPCs in region")
        return
    flow_logs = ctx._paginate("ec2", "describe_flow_logs", "FlowLogs")
    active = {f.get("ResourceId") for f in flow_logs if f.get("FlowLogStatus", "ACTIVE") == "ACTIVE"}
    for vpc in ctx.vpcs:
        vid = vpc["VpcId"]
        yield CheckResult(
            name_tag(vpc, vid),
            f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:vpc/{vid}",
            "PASS" if vid in active else "FAIL",
            {"vpc_id": vid, "is_default": vpc.get("IsDefault", False), "flow_logs_active": vid in active},
            {"vpc_id": vid},
        )


@check("NW-AWS-EC2-007")
def public_ebs_snapshots(ctx: ScanContext) -> Iterator[CheckResult]:
    ec2 = ctx.client("ec2")
    snapshots = ctx._paginate("ec2", "describe_snapshots", "Snapshots", OwnerIds=["self"])
    if not snapshots:
        yield none_found("no-ebs-snapshots", "No EBS snapshots owned by this account in region")
        return
    for snap in snapshots:
        sid = snap["SnapshotId"]
        perms = ec2.describe_snapshot_attribute(SnapshotId=sid, Attribute="createVolumePermission").get(
            "CreateVolumePermissions", []
        )
        public = any(p.get("Group") == "all" for p in perms)
        yield CheckResult(
            name_tag(snap, sid),
            f"arn:aws:ec2:{ctx.region}::snapshot/{sid}",
            "FAIL" if public else "PASS",
            {"snapshot_id": sid, "volume_id": snap.get("VolumeId"), "public": public, "shared_with": perms},
            {"snapshot_id": sid},
        )


# ----------------------------------------------------------------------------
# CloudTrail
# ----------------------------------------------------------------------------
def _no_trails() -> CheckResult:
    return CheckResult("no-trails-configured", "arn:aws:cloudtrail:::none", "FAIL", {"reason": "No CloudTrail trails exist in the account"})


@check("NW-AWS-CT-003")
def trail_kms_encryption(ctx: ScanContext) -> Iterator[CheckResult]:
    if not ctx.trails:
        yield _no_trails()
        return
    for t in ctx.trails:
        kms = t.get("KmsKeyId")
        yield CheckResult(
            t.get("Name", "unnamed-trail"),
            t.get("TrailARN", ""),
            "PASS" if kms else "FAIL",
            {"KmsKeyId": kms},
            {"trail_name": t.get("Name", "")},
        )


@check("NW-AWS-CT-004")
def trail_logging_active(ctx: ScanContext) -> Iterator[CheckResult]:
    if not ctx.trails:
        yield _no_trails()
        return
    ct = ctx.client("cloudtrail")
    for t in ctx.trails:
        status = ct.get_trail_status(Name=t.get("TrailARN") or t["Name"])
        logging_on = bool(status.get("IsLogging"))
        yield CheckResult(
            t.get("Name", "unnamed-trail"),
            t.get("TrailARN", ""),
            "PASS" if logging_on else "FAIL",
            {"IsLogging": logging_on, "LatestDeliveryError": status.get("LatestDeliveryError")},
            {"trail_name": t.get("Name", "")},
        )


@check("NW-AWS-CT-005")
def trail_bucket_logging(ctx: ScanContext) -> Iterator[CheckResult]:
    if not ctx.trails:
        yield _no_trails()
        return
    for bucket in sorted({t["S3BucketName"] for t in ctx.trails if t.get("S3BucketName")}):
        try:
            cfg = _bucket_logging(ctx, bucket)
            details: Dict[str, Any] = {"LoggingEnabled": cfg} if cfg else {"reason": "Server access logging is not configured"}
        except ClientError as e:
            if error_code(e) not in ("AccessDenied", "NoSuchBucket"):
                raise
            # Trail buckets often live in a central logging account we cannot read from here
            cfg, details = None, {"reason": f"{error_code(e)} reading bucket logging (bucket may be in another account)"}
        yield CheckResult(bucket, f"arn:aws:s3:::{bucket}", "PASS" if cfg else "FAIL", details, {"bucket_name": bucket})


# ----------------------------------------------------------------------------
# RDS — instance-level settings; Aurora members inherit these from their cluster
# ----------------------------------------------------------------------------
def _rds_results(ctx: ScanContext, attr: str, passes: Callable[[Any], bool], skip_cluster_members: bool) -> Iterator[CheckResult]:
    instances = [i for i in ctx.db_instances if not (skip_cluster_members and i.get("DBClusterIdentifier"))]
    if not instances:
        yield none_found("no-rds-instances-in-region", "No applicable RDS DB instances in region")
        return
    for inst in instances:
        db_id = inst["DBInstanceIdentifier"]
        value = inst.get(attr)
        yield CheckResult(
            db_id,
            inst.get("DBInstanceArn", f"arn:aws:rds:{ctx.region}:{ctx.account_id}:db:{db_id}"),
            "PASS" if passes(value) else "FAIL",
            {attr: value, "Engine": inst.get("Engine")},
            {"instance_id": db_id},
        )


@check("NW-AWS-RDS-003")
def rds_auto_minor_upgrade(ctx: ScanContext) -> Iterator[CheckResult]:
    yield from _rds_results(ctx, "AutoMinorVersionUpgrade", lambda v: v is True, skip_cluster_members=False)


@check("NW-AWS-RDS-004")
def rds_multi_az(ctx: ScanContext) -> Iterator[CheckResult]:
    yield from _rds_results(ctx, "MultiAZ", lambda v: v is True, skip_cluster_members=True)


@check("NW-AWS-RDS-005")
def rds_backups(ctx: ScanContext) -> Iterator[CheckResult]:
    yield from _rds_results(ctx, "BackupRetentionPeriod", lambda v: (v or 0) >= RDS_MIN_BACKUP_DAYS, skip_cluster_members=True)


@check("NW-AWS-RDS-006")
def rds_deletion_protection(ctx: ScanContext) -> Iterator[CheckResult]:
    yield from _rds_results(ctx, "DeletionProtection", lambda v: v is True, skip_cluster_members=True)


# ----------------------------------------------------------------------------
# KMS / Config / GuardDuty (regional)
# ----------------------------------------------------------------------------
@check("NW-AWS-KMS-001")
def kms_rotation(ctx: ScanContext) -> Iterator[CheckResult]:
    kms = ctx.client("kms")
    aliases: Dict[str, str] = {}
    for a in ctx._paginate("kms", "list_aliases", "Aliases"):
        if a.get("TargetKeyId") and not a["AliasName"].startswith("alias/aws/"):
            aliases.setdefault(a["TargetKeyId"], a["AliasName"])
    evaluated = 0
    for key in ctx._paginate("kms", "list_keys", "Keys"):
        meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
        # Rotation applies only to enabled, symmetric, KMS-generated customer managed keys
        if (
            meta.get("KeyManager") != "CUSTOMER"
            or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"
            or meta.get("KeyState") != "Enabled"
            or meta.get("Origin", "AWS_KMS") != "AWS_KMS"
        ):
            continue
        evaluated += 1
        enabled = kms.get_key_rotation_status(KeyId=meta["KeyId"]).get("KeyRotationEnabled", False)
        yield CheckResult(
            aliases.get(meta["KeyId"], meta["KeyId"]),
            meta["Arn"],
            "PASS" if enabled else "FAIL",
            {"key_id": meta["KeyId"], "KeyRotationEnabled": enabled},
            {"key_id": meta["KeyId"]},
        )
    if not evaluated:
        yield none_found("no-customer-managed-keys", "No enabled symmetric customer managed KMS keys in region")


@check("NW-AWS-CFG-001")
def config_recorder(ctx: ScanContext) -> Iterator[CheckResult]:
    cfg = ctx.client("config")
    recorders = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
    statuses = {s["name"]: s for s in cfg.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])}
    recording = [
        r["name"]
        for r in recorders
        if statuses.get(r["name"], {}).get("recording") and (r.get("recordingGroup") or {}).get("allSupported", True)
    ]
    yield CheckResult(
        f"config-recorder-{ctx.region}",
        f"arn:aws:config:{ctx.region}:{ctx.account_id}:config-recorder",
        "PASS" if recording else "FAIL",
        {"recorders": [r["name"] for r in recorders], "recording_all_resources": recording}
        if recorders
        else {"reason": "No configuration recorder exists in this region"},
        {"account_id": ctx.account_id},
    )


@check("NW-AWS-GD-001")
def guardduty_enabled(ctx: ScanContext) -> Iterator[CheckResult]:
    gd = ctx.client("guardduty")
    detectors = gd.list_detectors().get("DetectorIds", [])
    enabled = [d for d in detectors if gd.get_detector(DetectorId=d).get("Status") == "ENABLED"]
    yield CheckResult(
        f"guardduty-{ctx.region}",
        f"arn:aws:guardduty:{ctx.region}:{ctx.account_id}:detector",
        "PASS" if enabled else "FAIL",
        {"detectors": detectors, "enabled": enabled} if detectors else {"reason": "No GuardDuty detector in this region"},
    )
