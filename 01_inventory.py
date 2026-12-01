#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

import pandas as pd

# ============================================================
# CONFIG
# ============================================================

KEEP_SEVERITIES = {
    "critical",
    "high",
    "medium",
}

EXCLUDED_TITLE_KEYWORDS = [
    "defender plan enabled",
    "defender enabled",
    "already enabled",
    "image vulnerability scanning enabled",
    "container image vulnerability scanning enabled",
    "diagnostic settings configured",
    "logging enabled",
    "monitoring enabled",
]

# ============================================================
# HELPERS
# ============================================================

def extract_resource_group(resource_uid):

    if not resource_uid:
        return "tenant"

    match = re.search(
        r"/resourceGroups/([^/]+)",
        str(resource_uid),
        re.IGNORECASE,
    )

    if match:
        return match.group(1)

    return "tenant"

def extract_resource_name(resources):
    try:
        if isinstance(resources, list) and resources:
            return resources[0].get("name", "")
    except Exception:
        pass

    return ""


def extract_resource_uid(resources):
    try:
        if isinstance(resources, list) and resources:
            return resources[0].get("uid", "")
    except Exception:
        pass

    return ""


def extract_resource_type(resources):
    try:
        if isinstance(resources, list) and resources:
            return resources[0].get("type", "")
    except Exception:
        pass

    return ""


def extract_compliance(value):
    if not isinstance(value, dict):
        return ""

    return ", ".join(sorted(value.keys()))

def normalize_severity(value: str) -> str:
    if not value:
        return ""

    value = str(value).strip().lower()

    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "informational": "Informational",
        "info": "Informational",
    }

    return mapping.get(value, value.title())


#def categorize_row(service_name, resource_type, title):
#    text = " ".join(
#        [
#            str(service_name),
#            str(resource_type),
#            str(title),
#        ]
#    ).lower()

#    for key, category in CATEGORY_MAP.items():
#        if key in text:
#            return category

#    return "Other"

def make_vuln_hash(
    subscription_id,
    resource_uid,
    check_id,
    resource_name,
):
    raw = "|".join([
        str(subscription_id or "").strip().lower(),
        str(resource_uid or "").strip().lower(),
        str(check_id or "").strip().lower(),
        str(resource_name or "").strip().lower(),
    ])

    return hashlib.sha256(
        raw.encode("utf-8")
    ).hexdigest()

# ============================================================
# LOAD JSON FILES
# ============================================================

def load_all_findings(input_dir: Path) -> pd.DataFrame:

    # Use latest timestamped scan directory
 #   scan_dirs = sorted(
 #       [
 #           d for d in input_dir.iterdir()
 #           if d.is_dir()
 #       ]
 #   )

 #   if scan_dirs:
 #       input_dir = scan_dirs[-1]

 #   print(f"Using scan directory: {input_dir}")

    print(f"Using input directory: {input_dir}")

    json_files = []

    for json_file in input_dir.rglob("*"):

        if not json_file.is_file():
            continue

        name = json_file.name.lower()

        if name.startswith("cloud_inventory_"):
            continue

        if "/compliance/" in str(json_file).lower():
            continue

        if (
            name.endswith(".json")
            or name.endswith(".ocsf.json")
            or name.endswith(".jsonl")
            or name.endswith(".ndjson")
        ):
            json_files.append(json_file)

    print(f"JSON files discovered: {len(json_files)}")

    for json_file in json_files:
        print(f"  {json_file}")

    if not json_files:

        print("\nFiles discovered:\n")

 #       for f in input_dir.rglob("*"):
 #           print(f)
        
        for f in input_dir.rglob("*"):
            if f.is_file():
                print(f)

        raise RuntimeError(
            f"No JSON files found under {input_dir}"
        )

    frames = []

    for json_file in json_files:
        try:
            with open(
                json_file,
                "r",
                encoding="utf-8"
            ) as fp:
                data = json.load(fp)

            if isinstance(data, dict):
                data = [data]

            df = pd.json_normalize(data)

            df["SOURCE_FILE"] = json_file.name

            frames.append(df)

        except Exception as exc:
            print(
                f"WARNING: Failed loading {json_file}: {exc}"
            )

    if not frames:
        raise RuntimeError(
            "No valid JSON files found."
        )

    inventory = pd.concat(
        frames,
        ignore_index=True
    )

    return inventory


# ============================================================
# FILTERS
# ============================================================

def apply_filters(df: pd.DataFrame):

    excluded_rows = []

    # -----------------------------------
    # FAILED FINDINGS ONLY
    # -----------------------------------

    fail_mask = (
        df["status_code"]
        .astype(str)
        .str.upper()
        == "FAIL"
    )

    excluded_rows.append(
        df[~fail_mask].assign(
            EXCLUSION_REASON="NON_FAIL_RESULT"
        )
    )

    df = df[fail_mask]

    # -----------------------------------
    # INFORMATIONAL
    # -----------------------------------

    sev = (
        df["severity"]
        .astype(str)
        .str.lower()
        .fillna("")
    )

    info_mask = sev.isin(
        [
            "informational",
            "info",
            "",
        ]
    )

    excluded_rows.append(
        df[info_mask].assign(
            EXCLUSION_REASON="INFO_ONLY"
        )
    )

    df = df[~info_mask]

    # -----------------------------------
    # DEFENDER NOISE
    # -----------------------------------

    title_series = (
        df["finding_info.title"]
        .astype(str)
        .str.lower()
    )

    defender_mask = title_series.apply(
        lambda x: any(
            keyword in x
            for keyword in EXCLUDED_TITLE_KEYWORDS
        )
    )

    excluded_rows.append(
        df[defender_mask].assign(
            EXCLUSION_REASON="DEFENDER_NOISE"
        )
    )

    df = df[~defender_mask]

    # -----------------------------------
    # DUPLICATES
    # -----------------------------------

  #  before = len(df)

  #  duplicate_columns = []

  #  duplicates_removed = 0

    excluded_df = pd.concat(
        excluded_rows,
        ignore_index=True
    )

    return (
        df,
        excluded_df,
#        duplicates_removed,
    )

# ============================================================
# NORMALIZATION
# ============================================================

def normalize_inventory(df: pd.DataFrame):

    df = df.copy()

    df["RESOURCE_NAME"] = (
        df["resources"]
        .apply(extract_resource_name)
    )

    df["RESOURCE_UID"] = (
        df["resources"]
        .apply(extract_resource_uid)
        .replace("", "SUBSCRIPTION_LEVEL")
    )

    df["RESOURCE_GROUP"] = (
        df["RESOURCE_UID"]
        .apply(extract_resource_group)
    )

    # --------------------------------------------------------
    # Fix GUID-only resource names
    # --------------------------------------------------------

    guid_pattern = (
        r"^[0-9a-fA-F]{8}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{12}$"
    )

    guid_mask = (
        df["RESOURCE_NAME"]
        .astype(str)
        .str.match(
            guid_pattern,
            na=False,
        )
    )

    df.loc[
        guid_mask,
        "RESOURCE_NAME"
    ] = (
        "Subscription: "
        + df.loc[
            guid_mask,
            "cloud.account.name"
        ].astype(str)
    )


    # --------------------------------------------------------
    # Extract name from Azure resource ID if blank
    # --------------------------------------------------------

    missing_name_mask = (
        df["RESOURCE_NAME"]
        .astype(str)
        .str.strip()
        .eq("")
    )

    df.loc[
        missing_name_mask,
        "RESOURCE_NAME"
    ] = (
        df.loc[
            missing_name_mask,
            "RESOURCE_UID"
        ]
        .astype(str)
        .str.rstrip("/")
        .str.split("/")
        .str[-1]
    )

 #   df["TENANT_NAME"] = (
 #       df["cloud.org.name"]
 #       .fillna("Tenant")
 #       .replace(
 #           {
 #               "Tenant: Unknown tenant domain (missing AAD permissions)": "Tenant"
 #           }
 #       )
 #   )

    df["TENANT_NAME"] = (
        df.get("cloud.org.name", pd.Series([""] * len(df), index=df.index))
        .fillna("Tenant")
        .replace(
            r"Tenant: Unknown tenant domain.*",
            "Tenant",
            regex=True,
        )
    )

    df["RESOURCE_TYPE"] = (
        df["resources"]
        .apply(extract_resource_type)
    )

    df["SEVERITY"] = (
        df["severity"]
        .apply(normalize_severity)
    )

    df["CATEGORY"] = (
        df["finding_info.analytic.category"]
        .fillna("Other")
        .astype(str)
        .str.title()
    )

#    df["COMPLIANCE"] = (
#        df["unmapped.compliance"]
#        .apply(extract_compliance)
#    )

    if "unmapped.compliance" in df.columns:
        df["COMPLIANCE"] = (
            df["unmapped.compliance"]
            .apply(extract_compliance)
        )
    else:
        df["COMPLIANCE"] = ""
    
    df["VULN_HASH"] = df.apply(
        lambda row: make_vuln_hash(
            row.get("cloud.account.uid", ""),
            row.get("RESOURCE_UID", ""),
            row.get("metadata.event_code", ""),
            row.get("RESOURCE_NAME", ""),
        ),
        axis=1,
    )

    inventory = pd.DataFrame(
        {
            "SCAN_DATE":
                df.get(
                    "time_dt",
                    pd.Series([""] * len(df), index=df.index)
                ),

            "SUBSCRIPTION_NAME":
                df["cloud.account.name"],

            "TENANT_NAME":
                df["TENANT_NAME"],

            "SUBSCRIPTION_ID":
                df["cloud.account.uid"],

            "RESOURCE_TYPE":
                df["RESOURCE_TYPE"],

            "RESOURCE_NAME":
                df["RESOURCE_NAME"],

            "RESOURCE_UID":
                df["RESOURCE_UID"],

            "RESOURCE_GROUP":
                df["RESOURCE_GROUP"],

            "CHECK_ID":
                df["metadata.event_code"],

            "CHECK_TITLE":
                df["finding_info.title"],

            "SEVERITY":
                df["SEVERITY"],

            "CATEGORY":
                df["CATEGORY"],

            "SERVICE_NAME":
                df["finding_info.analytic.category"],

            "STATUS":
                df["status_code"],

            "DESCRIPTION":
                df.get(
                    "finding_info.desc",
                    pd.Series([""] * len(df), index=df.index)
                ),

            "RISK":
                df.get(
                    "risk_details",
                    pd.Series([""] * len(df), index=df.index)
                ),

            "REMEDIATION":
                df.get(
                    "remediation.desc",
                    pd.Series([""] * len(df), index=df.index)
                ),

            "COMPLIANCE":
                df["COMPLIANCE"],

            "VULN_HASH":
                df["VULN_HASH"],

            "SOURCE_FILE":
                df["SOURCE_FILE"],
        }
    )

    print("\nRESOURCE SAMPLE\n")

    print(df.columns.tolist())

    print(f"Rows loaded: {len(df)}")

    print(
        inventory[
            [
                "RESOURCE_GROUP",
                "RESOURCE_TYPE",
                "RESOURCE_NAME",
                "RESOURCE_UID",
                "CHECK_ID",
            ]
        ].head(20)
    )

    print(f"Inventory rows: {len(inventory)}")

    return inventory

# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input",
        required=True,
        help="Prowler results folder"
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Output folder"
    )

    args = parser.parse_args()

    input_dir = Path(
        args.input
    )

    output_dir = Path(
        args.output
    )

    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    print(
        "Loading Prowler OCSF JSON files..."
    )

    raw = load_all_findings(
        input_dir
    )

    print(f"Raw findings loaded: {len(raw)}")

    print("\nRAW Columns:\n")

    for c in sorted(raw.columns):
        print(c)

    print()

    (
        filtered,
        excluded,
    #    duplicates_removed,
    ) = apply_filters(raw)

    inventory = normalize_inventory(
        filtered
    )

    duplicate_analysis = (
        inventory
        .groupby(
            [
                "SUBSCRIPTION_ID",
                "RESOURCE_UID",
                "CHECK_ID",
            ]
        )
        .size()
        .reset_index(
            name="Count"
        )
        .sort_values(
            "Count",
            ascending=False,
        )
    )

    duplicate_analysis.to_csv(
        output_dir /
        "duplicate_findings_analysis.csv",
        index=False,
    )


    # -----------------------------------
    # DUPLICATE ANALYSIS AND REMOVAL
    # -----------------------------------

    pre_dedup_count = len(inventory)

    # Normalize comparison fields
    dedup_columns = [
        "SUBSCRIPTION_ID",
        "RESOURCE_UID",
        "CHECK_ID",
        "RESOURCE_NAME",
    ]

    for column in dedup_columns:
        inventory[column] = (
            inventory[column]
            .fillna("")
            .astype(str)
            .str.strip()
            .str.lower()
        )

    # Identify Entra findings
    entra_mask = (
        inventory["CHECK_ID"]
        .str.startswith("entra_", na=False)
    )

    # Exact duplicates across all findings
    exact_duplicate_mask = inventory.duplicated(
        subset=dedup_columns,
        keep="first",
    )

    exact_duplicates_removed = int(
        exact_duplicate_mask.sum()
    )

    # Remove exact duplicates
    inventory = inventory.loc[
        ~exact_duplicate_mask
    ].copy()

    # Separate Entra and subscription duplicate statistics
    entra_duplicates_removed = int(
        (
            exact_duplicate_mask
            & entra_mask
        ).sum()
    )

    subscription_duplicates_removed = int(
        (
            exact_duplicate_mask
            & ~entra_mask
        ).sum()
    )

    post_dedup_count = len(inventory)

    print("\nDEDUPLICATION SUMMARY")
    print("-" * 45)
    print(f"Before deduplication: {pre_dedup_count}")
    print(f"Exact duplicates removed: {exact_duplicates_removed}")
    print(f"Entra duplicates removed: {entra_duplicates_removed}")
    print(f"Subscription duplicates removed: {subscription_duplicates_removed}")
    print(f"Remaining findings: {post_dedup_count}")


    llm_input = inventory[
        inventory["SEVERITY"].isin(
            [
                "Critical",
                "High",
                "Medium",
            ]
        )
    ].copy()

    inventory_csv = (
        output_dir
        / "cloud_inventory.csv"
    )

    llm_csv = (
        output_dir
        / "cloud_llm_input.csv"
    )

    excluded_csv = (
        output_dir
        / "cloud_excluded.csv"
    )

    metrics_csv = (
        output_dir
        / "cloud_metrics_summary.csv"
    )

    inventory.to_csv(
        inventory_csv,
        index=False,
    )

    llm_input.to_csv(
        llm_csv,
        index=False,
    )

    excluded.to_csv(
        excluded_csv,
        index=False,
    )

    # --------------------------------------------------------
    # Subscription Metrics
    # --------------------------------------------------------

    subscription_metrics = (
        inventory
        .pivot_table(
            index="SUBSCRIPTION_NAME",
            columns="SEVERITY",
            values="CHECK_ID",
            aggfunc="count",
            fill_value=0,
        )
        .reset_index()
    )

    for severity in [
        "Critical",
        "High",
        "Medium",
        "Low",
    ]:
        if severity not in subscription_metrics.columns:
            subscription_metrics[severity] = 0

    subscription_metrics["TOTAL"] = (
        subscription_metrics[
            [
                "Critical",
                "High",
                "Medium",
                "Low",
            ]
        ]
        .sum(axis=1)
    )

    subscription_metrics_csv = (
        output_dir
        / "cloud_subscription_metrics.csv"
    )

    subscription_metrics.to_csv(
        subscription_metrics_csv,
        index=False,
    )

    # --------------------------------------------------------
    # Resource Group Metrics
    # --------------------------------------------------------

    resourcegroup_metrics = (
        inventory
        .pivot_table(
            index=[
                "SUBSCRIPTION_NAME",
                "RESOURCE_GROUP",
            ],
            columns="SEVERITY",
            values="CHECK_ID",
            aggfunc="count",
            fill_value=0,
        )
        .reset_index()
    )

    for severity in [
        "Critical",
        "High",
        "Medium",
        "Low",
    ]:
        if severity not in resourcegroup_metrics.columns:
            resourcegroup_metrics[severity] = 0

    resourcegroup_metrics["TOTAL"] = (
        resourcegroup_metrics[
            [
                "Critical",
                "High",
                "Medium",
                "Low",
            ]
        ]
        .sum(axis=1)
    )

    resourcegroup_metrics_csv = (
        output_dir
        / "cloud_resourcegroup_metrics.csv"
    )

    resourcegroup_metrics.to_csv(
        resourcegroup_metrics_csv,
        index=False,
    )

    # --------------------------------------------------------
    # Category Metrics
    # --------------------------------------------------------

    category_metrics = (
        inventory
        .pivot_table(
            index="CATEGORY",
            columns="SEVERITY",
            values="CHECK_ID",
            aggfunc="count",
            fill_value=0,
        )
        .reset_index()
    )

    for severity in [
        "Critical",
        "High",
        "Medium",
        "Low",
    ]:
        if severity not in category_metrics.columns:
            category_metrics[severity] = 0

    category_metrics["TOTAL"] = (
        category_metrics[
            [
                "Critical",
                "High",
                "Medium",
                "Low",
            ]
        ]
        .sum(axis=1)
    )

    category_metrics_csv = (
        output_dir
        / "cloud_category_metrics.csv"
    )

    category_metrics.to_csv(
        category_metrics_csv,
        index=False,
    )

    # --------------------------------------------------------
    # Executive Metrics Summary
    # --------------------------------------------------------

    critical_count = (
        inventory["SEVERITY"] == "Critical"
    ).sum()

    high_count = (
        inventory["SEVERITY"] == "High"
    ).sum()

    medium_count = (
        inventory["SEVERITY"] == "Medium"
    ).sum()

    print(
        f"Severity Totals: "
        f"Critical={critical_count}, "
        f"High={high_count}, "
        f"Medium={medium_count}"
    )

    print(
        f"Severity Sum: "
        f"{critical_count + high_count + medium_count}"
    )

    print(
        f"Inventory Count: "
        f"{len(inventory)}"
    )

    metrics = pd.DataFrame(
        [
            {
                "Metric": "Subscriptions Scanned",
                "Value": inventory[
                    "SUBSCRIPTION_ID"
                ].nunique(),
            },
            {
                "Metric": "Total Findings",
                "Value": len(inventory),
            },
            {
                "Metric": "Critical Findings",
                "Value": (
                    inventory["SEVERITY"]
                    == "Critical"
                ).sum(),
            },
            {
                "Metric": "High Findings",
                "Value": (
                    inventory["SEVERITY"]
                    == "High"
                ).sum(),
            },
            {
                "Metric": "Medium Findings",
                "Value": (
                    inventory["SEVERITY"]
                    == "Medium"
                ).sum(),
            },
            {
                "Metric": "Resources Impacted",
                "Value": inventory[
                    "RESOURCE_UID"
                ].nunique(),
            },
            {
                "Metric": "Resource Groups",
                "Value": inventory[
                    "RESOURCE_GROUP"
                ].nunique(),
            },
            {
                "Metric": "Excluded Findings",
                "Value": len(excluded),
            },
    #        {
    #            "Metric": "Duplicate Findings Removed",
    #            "Value": duplicates_removed,
    #        },
        ]
    )

    metrics.to_csv(
        metrics_csv,
        index=False,
    )

    # --------------------------------------------------------
    # Console Summary
    # --------------------------------------------------------

    print()
    print("=" * 60)
    print("Cloud ARC Inventory Build Complete")
    print("=" * 60)
    print()

    print("Created Files:")

    print(
        f"  {inventory_csv}"
    )

    print(
        f"  {llm_csv}"
    )

    print(
        f"  {excluded_csv}"
    )

    print(
        f"  {subscription_metrics_csv}"
    )

    print(
        f"  {resourcegroup_metrics_csv}"
    )

    print(
        f"  {category_metrics_csv}"
    )

    print(
        f"  {metrics_csv}"
    )

    print()

    print(
        f"Subscriptions: "
        f"{inventory['SUBSCRIPTION_ID'].nunique()}"
    )

    print(
        f"Inventory Findings: "
        f"{len(inventory)}"
    )

    print(
        f"LLM Findings: "
        f"{len(llm_input)}"
    )

    print(
        f"Excluded Findings: "
        f"{len(excluded)}"
    )

 #   print(
 #       f"Duplicates Removed: "
 #       f"{duplicates_removed}"
 #   )

    print()

    print("=" * 60)

if __name__ == "__main__":
    main()
