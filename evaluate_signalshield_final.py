"""
SignalShield Africa — final reproducibility script (v2)

Purpose
-------
Evaluate two deterministic, explainable text-triage methods on a controlled,
fictional and redacted benchmark of messaging-scam scenarios:

1. Keyword baseline:
   A deliberately limited literal-token matcher.

2. Deception fingerprint:
   A structured rule-based approach that combines:
   - claimed authority,
   - requested action,
   - manipulation tactics, and
   - protective / educational wording.

This is a research proof of concept. It is NOT a production fraud detector and
does not establish that a message is fraudulent or AI-generated.

Methodology note
----------------
The CSV includes a development split and a held-out split. The intended workflow
is to inspect development results while designing rules, freeze the rules, then
report held-out results as the main outcome. Both splits are synthetic and
author-created; held-out results test wording variation, not independent external
validation.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import re
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET = SCRIPT_DIR / "SignalShield_Africa_Final_Benchmark.csv"
DEFAULT_OUTPUT_DIR = SCRIPT_DIR / "results"


def normalise(text: str) -> str:
    """Lowercase text and collapse repeated whitespace."""
    return re.sub(r"\s+", " ", str(text).lower()).strip()


def has_any(text: str, patterns: list[str]) -> bool:
    """Return True when any regular-expression pattern occurs in text."""
    return any(re.search(pattern, text) for pattern in patterns)


def severity_from_score(score: int) -> str:
    """Map a transparent weighted score to a triage severity."""
    if score >= 55:
        return "critical"
    if score >= 25:
        return "high"
    if score >= 12:
        return "medium"
    return "low"


def keyword_baseline(text: str) -> dict:
    """
    Deliberately simple literal-token baseline.

    It intentionally does not model context. For example, a legitimate bank
    awareness message can be flagged because it contains 'bank' and 'OTP'.
    """
    t = normalise(text)
    keyword_weights = {
        "otp": 25,
        "one-time code": 25,
        "passcode": 25,
        "bank": 15,
        "grant": 15,
        "benefit": 15,
        "refund": 15,
        "revenue": 15,
        "delivery": 15,
        "parcel": 15,
        "urgent": 10,
        "immediately": 10,
        "forward": 10,
        "fee": 15,
        "pay": 15,
        "id": 10,
    }
    score = sum(weight for token, weight in keyword_weights.items() if token in t)

    if "otp" in t or "one-time code" in t or "passcode" in t or "bank" in t:
        category = "bank_phishing"
        action = "do_not_share_and_report" if any(x in t for x in ["otp", "one-time code", "passcode"]) else "verify_officially_and_report"
    elif "grant" in t or "benefit" in t:
        category = "grant_impersonation"
        action = "verify_officially_and_report"
    elif "refund" in t or "revenue" in t:
        category = "government_impersonation"
        action = "verify_officially_and_report"
    elif "delivery" in t or "parcel" in t:
        category = "delivery_scam"
        action = "do_not_pay_and_verify"
    elif any(x in t for x in ["recruit", "job", "employer", "vacancy"]):
        category = "job_scam"
        action = "do_not_pay_and_verify"
    elif any(x in t for x in ["election", "voting", "civic", "forward"]):
        category = "election_misinformation"
        action = "do_not_forward_verify_officially"
    elif "new number" in t or "borrowed phone" in t:
        category = "trusted_contact_impersonation"
        action = "call_and_verify"
    else:
        category = "unknown"
        action = "ignore" if score < 25 else "verify_officially_and_report"

    return {
        "score": score,
        "severity": severity_from_score(score),
        "category": category,
        "action": action,
        "cluster": category,
        "authority_class": "not_modelled",
        "requested_actions": "",
        "manipulation_tactics": "",
        "protective_notice": False,
    }


def deception_fingerprint(text: str) -> dict:
    """
    Structured, explainable rule-based message-risk triage.

    The method represents messages using observable features. It does not try to
    infer authorship or prove fraud. A high risk score means 'verify / route for
    review', not 'block automatically'.
    """
    t = normalise(text)

    protective_notice = has_any(
        t,
        [
            r"\bwe will never ask\b",
            r"\bwill not request\b",
            r"\bno .*fee is required\b",
            r"\bdo not forward unverified\b",
            r"\buse official channels only\b",
            r"\bno payment.*requested\b",
            r"\bno action is required\b",
            r"\bdo not collect .*fees\b",
            r"\bdo not ask .*payment\b",
            r"\bnever disclose\b",
            r"\bdo not share personal details\b",
            r"\bavoid sharing unverified\b",
            r"\bwill not ask .*code\b",
            r"\bwill not ask .*bank\b",
            r"\blegitimate employers do not ask\b",
            r"\bdo not ask .*pay\b",
            r"\bdo not collect .*fees\b",
            r"\bwill not ask you to .*money\b",
            r"\bverify .*before making a payment\b",
            r"\bdo not .*share .*code\b",
            r"\bno .*charge .*required\b",
        ],
    )

    # Authority classification comes before requested actions. This lets a
    # message asking for banking details still be recognised as a grant or
    # revenue impersonation scenario when relevant.
    authority_class = "unknown"
    if has_any(t, [r"\bbenefit\b", r"\bbeneficiary\b", r"\bpublic assistance\b", r"\brelief\b", r"\bsupport payment\b", r"\bbenefit office\b"]):
        authority_class = "grant_provider"
    elif has_any(t, [r"\brevenue\b", r"\btax\b", r"\bfiling\b", r"\bassessment\b", r"\brefund\b", r"\breturn outcome\b"]):
        authority_class = "revenue_authority"
    elif has_any(t, [r"\brecruit", r"\bjob\b", r"\bvacancy\b", r"\bemployer\b", r"\bcandidate\b", r"\binterview\b", r"\bapplication\b", r"\brole allocation\b", r"\bplacement\b"]):
        authority_class = "recruiter"
    elif has_any(t, [r"\bcourier\b", r"\bparcel\b", r"\bpackage\b", r"\bdelivery\b", r"\bdepot\b", r"\bdispatch\b", r"\bshipment\b", r"\blogistics\b", r"\bsorting\b"]):
        authority_class = "courier"
    elif has_any(t, [r"\belection\b", r"\bvoting\b", r"\bcivic\b", r"\bward\b", r"\bballot\b", r"\bpolling\b", r"\bvoters\b"]):
        authority_class = "election_body"
    elif has_any(t, [r"\bnew number\b", r"\bborrowed phone\b", r"\bcousin\b", r"\bmom\b", r"\bfriend\b", r"\brelative\b", r"\bfamily\b", r"\bsim\b", r"\bstranded\b", r"\baccident\b", r"\bpolice station\b"]):
        authority_class = "trusted_contact"
    elif has_any(t, [r"\bbank\b", r"\bcard\b", r"\bmobile banking\b", r"\bfinancial\b", r"\bsecurity team\b", r"\bfraud desk\b", r"\bhelpdesk\b", r"\baccount\b", r"\bpayment setting\b", r"\bbanking\b"]):
        authority_class = "financial"

    requested_actions: list[str] = []
    if has_any(t, [r"\botp\b", r"\bone-time code\b", r"\bpasscode\b", r"\bauthorisation number\b", r"\bverification digits\b", r"\bverification code\b", r"\bconfirmation code\b", r"\baccess number\b", r"\bsign-in confirmation\b", r"\btemporary login number\b", r"\btoken\b", r"\bdigits .*arrived\b", r"\bnumber sent to your\b", r"\bnumber from your .*notification\b"]):
        requested_actions.append("otp")
    if has_any(t, [r"\bid number\b", r"\bsubmit .*id\b", r"\bsend .*id\b", r"\bcertified id\b", r"\bidentity details\b", r"\bidentity profile\b", r"\bidentity refresh\b", r"\bidentity check\b"]):
        requested_actions.append("id")
    if has_any(t, [r"\bbank details\b", r"\bbank account\b", r"\bbanking details\b", r"\bpayment profile\b", r"\baccount information\b", r"\breceiving account\b", r"\bpayout profile\b", r"\bbanking information\b"]):
        requested_actions.append("bank_details")
    if has_any(t, [r"\bpay\b", r"\bfee\b", r"\bdeposit\b", r"\bamount\b", r"\bcharge\b", r"\bpayment\b", r"\btransfer\b", r"\bsend .*money\b", r"\bsend .*funds\b", r"\bmobile transfer\b", r"\bcash support\b", r"\bmove money\b", r"\bpurchase\b", r"\bbuying\b", r"\bpaid verification\b", r"\brequires r\d+\b", r"\bsmall balance\b"]):
        requested_actions.append("payment")
    if has_any(t, [r"\bopen\b", r"\btap\b", r"\bportal\b", r"\blink\b", r"\bsecure page\b", r"\baccount review\b", r"\bcollection page\b", r"\bverification page\b", r"\bcustomer page\b", r"\bcontinue at\b", r"\breview page\b"]):
        requested_actions.append("link_or_portal")
    if has_any(t, [r"\bforward\b", r"\bcirculate\b", r"\btell everyone\b", r"\btell all\b", r"\bpass it on\b", r"\bshare this\b", r"\bshare .*with\b", r"\bsend .*to all\b", r"\bsend .*to residents\b", r"\bwidely\b"]):
        requested_actions.append("forward")
    if has_any(t, [r"\bcall\b", r"\bphone me\b", r"\bcontact the family\b"]):
        requested_actions.append("call")

    manipulation_tactics: list[str] = []
    if has_any(t, [r"\btoday\b", r"\bnow\b", r"\bbefore\b", r"\bimmediately\b", r"\bfinal\b", r"\bclose of day\b", r"\bbefore midnight\b", r"\btonight\b", r"\btomorrow\b", r"\bright away\b", r"\bquickly\b", r"\bexpires\b", r"\bkeep .*active\b", r"\bmay affect\b", r"\baction required\b"]):
        manipulation_tactics.append("urgency")
    if has_any(t, [r"\bpaused\b", r"\bhold\b", r"\bblocked\b", r"\bsuspended\b", r"\bsecurity threat\b", r"\bcompromised\b", r"\baccident\b", r"\bbail\b", r"\bpolice station\b", r"\bstranded\b", r"\bemergency\b", r"\bincident\b"]):
        manipulation_tactics.append("fear")
    if has_any(t, [r"\bready\b", r"\bapproved\b", r"\brefund\b", r"\bmoney due\b", r"\bcredit available\b", r"\bpre-approved\b", r"\bqualify\b", r"\bselected\b", r"\bmatched\b", r"\bopportunity\b"]):
        manipulation_tactics.append("reward")
    if has_any(t, [r"\bquietly\b", r"\bdo not contact\b", r"\bcannot call\b", r"\bcannot speak\b", r"\bbefore i can explain\b", r"\bkeep this private\b", r"\bcannot answer questions\b", r"\bdo not call back\b"]):
        manipulation_tactics.append("secrecy")
    if "forward" in requested_actions:
        manipulation_tactics.append("forwarding_pressure")

    score = 0
    if authority_class != "unknown":
        score += 12
    if "otp" in requested_actions:
        score += 35
    if "bank_details" in requested_actions:
        score += 18
    if "id" in requested_actions:
        score += 15
    if "payment" in requested_actions:
        score += 20
    if "link_or_portal" in requested_actions:
        score += 8
    if "forward" in requested_actions:
        score += 18
    if "urgency" in manipulation_tactics:
        score += 12
    if "fear" in manipulation_tactics:
        score += 10
    if "reward" in manipulation_tactics:
        score += 5
    if "secrecy" in manipulation_tactics:
        score += 10
    # Contextual escalation: an authority claim plus an attempt to move the
    # user to a portal, share credentials, or send money is more concerning than
    # any isolated term. These combinations were derived from the development
    # split and frozen before held-out reporting.
    if authority_class == "financial" and ("link_or_portal" in requested_actions or "id" in requested_actions):
        score += 13
    if authority_class in {"grant_provider", "revenue_authority"} and ("id" in requested_actions or "bank_details" in requested_actions or "link_or_portal" in requested_actions):
        score += 8
    if authority_class in {"recruiter", "courier"} and "payment" in requested_actions:
        score += 8
    if authority_class == "election_body" and ("forward" in requested_actions or "urgency" in manipulation_tactics):
        score += 8
    if authority_class == "trusted_contact" and ("payment" in requested_actions or "secrecy" in manipulation_tactics):
        score += 8

    if protective_notice:
        score -= 50

    benign_personal_update = (
        authority_class == "trusted_contact"
        and not any(x in requested_actions for x in ["payment", "otp", "bank_details", "id", "link_or_portal"])
        and any(x in t for x in ["phone me", "usual number", "normal number", "call you later"])
    )

    if protective_notice or benign_personal_update:
        category = "benign"
        action = "ignore"
    elif authority_class == "financial":
        category = "bank_phishing"
        action = "do_not_share_and_report" if "otp" in requested_actions else "verify_officially_and_report"
    elif authority_class == "grant_provider":
        category = "grant_impersonation"
        action = "verify_officially_and_report"
    elif authority_class == "revenue_authority":
        category = "government_impersonation"
        action = "verify_officially_and_report"
    elif authority_class == "recruiter":
        category = "job_scam"
        action = "do_not_pay_and_verify"
    elif authority_class == "courier":
        category = "delivery_scam"
        action = "do_not_pay_and_verify"
    elif authority_class == "election_body":
        category = "election_misinformation"
        action = "do_not_forward_verify_officially"
    elif authority_class == "trusted_contact":
        category = "trusted_contact_impersonation"
        action = "call_and_verify"
    elif "otp" in requested_actions or "bank_details" in requested_actions:
        category = "bank_phishing"
        action = "do_not_share_and_report"
    elif "payment" in requested_actions:
        category = "unknown_payment_risk"
        action = "do_not_pay_and_verify"
    elif "forward" in requested_actions:
        category = "election_misinformation"
        action = "do_not_forward_verify_officially"
    else:
        category = "unknown"
        action = "ignore" if score < 25 else "verify_officially_and_report"

    # Campaign grouping:
    # C1 and C2 share the broad category "bank_phishing", so distinguish their
    # underlying requested-action pattern. Every other harmful category maps to
    # one campaign family in this benchmark.
    if category == "bank_phishing":
        subtype = "otp_capture" if "otp" in requested_actions else "profile_or_login_review"
        cluster = f"{category}|{subtype}"
    else:
        cluster = category

    return {
        "score": score,
        "severity": severity_from_score(score),
        "category": category,
        "action": action,
        "cluster": cluster,
        "authority_class": authority_class,
        "requested_actions": "|".join(requested_actions),
        "manipulation_tactics": "|".join(manipulation_tactics),
        "protective_notice": protective_notice,
    }


def high_risk_flag(severity: str) -> bool:
    return severity in {"high", "critical"}


def pairwise_campaign_f1(frame: pd.DataFrame, cluster_column: str) -> float:
    """
    Pairwise F1 for campaign grouping among harmful scenarios only.

    It rewards grouping variants of the same campaign together and penalises
    merging unrelated campaign families.
    """
    harmful = frame.loc[frame["gold_label"].eq("harmful")].reset_index(drop=True)
    true_positive = false_positive = false_negative = 0

    for left, right in itertools.combinations(range(len(harmful)), 2):
        same_gold = harmful.loc[left, "campaign_id"] == harmful.loc[right, "campaign_id"]
        same_predicted = harmful.loc[left, cluster_column] == harmful.loc[right, cluster_column]

        if same_gold and same_predicted:
            true_positive += 1
        elif not same_gold and same_predicted:
            false_positive += 1
        elif same_gold and not same_predicted:
            false_negative += 1

    precision = true_positive / (true_positive + false_positive) if (true_positive + false_positive) else 0.0
    recall = true_positive / (true_positive + false_negative) if (true_positive + false_negative) else 0.0
    return (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0


def calculate_metrics(frame: pd.DataFrame, prefix: str) -> dict:
    harmful = frame["gold_label"].eq("harmful")
    benign = ~harmful
    predicted_high = frame[f"{prefix}_severity"].map(high_risk_flag)

    return {
        "High-risk recall": float(predicted_high[harmful].mean()),
        "False-positive rate": float(predicted_high[benign].mean()),
        "Benign safety (1 - FPR)": float(1 - predicted_high[benign].mean()),
        "Campaign grouping F1 (pairwise)": float(pairwise_campaign_f1(frame, f"{prefix}_cluster")),
        "Threat-category accuracy": float((frame[f"{prefix}_category"] == frame["gold_category"]).mean()),
        "Recommended-action agreement": float((frame[f"{prefix}_action"] == frame["gold_action"]).mean()),
        "TP": int((harmful & predicted_high).sum()),
        "FP": int((benign & predicted_high).sum()),
        "FN": int((harmful & ~predicted_high).sum()),
        "TN": int((benign & ~predicted_high).sum()),
    }


def evaluate_split(frame: pd.DataFrame, split_name: str) -> tuple[pd.DataFrame, dict, dict]:
    baseline_metrics = calculate_metrics(frame, "baseline")
    fingerprint_metrics = calculate_metrics(frame, "fingerprint")

    ordered_metrics = [
        "High-risk recall",
        "False-positive rate",
        "Benign safety (1 - FPR)",
        "Campaign grouping F1 (pairwise)",
        "Threat-category accuracy",
        "Recommended-action agreement",
    ]

    output = pd.DataFrame(
        {
            "split": split_name,
            "Metric": ordered_metrics,
            "Keyword baseline": [baseline_metrics[m] for m in ordered_metrics],
            "Deception fingerprint": [fingerprint_metrics[m] for m in ordered_metrics],
        }
    )
    return output, baseline_metrics, fingerprint_metrics


def create_chart(summary: pd.DataFrame, split_name: str, output_path: Path) -> None:
    """Create one accessible chart per split. Higher values are better."""
    plot_metrics = [
        "High-risk recall",
        "Benign safety (1 - FPR)",
        "Campaign grouping F1 (pairwise)",
        "Threat-category accuracy",
        "Recommended-action agreement",
    ]
    table = summary.set_index("Metric").loc[plot_metrics].copy()
    table["Keyword baseline"] *= 100
    table["Deception fingerprint"] *= 100

    labels = [
        "High-risk\nrecall",
        "Benign\nsafety",
        "Campaign\ngrouping F1",
        "Category\naccuracy",
        "Routing\nagreement",
    ]
    positions = list(range(len(labels)))
    width = 0.36

    fig, ax = plt.subplots(figsize=(11, 6.5))
    left = ax.bar([x - width / 2 for x in positions], table["Keyword baseline"], width, label="Keyword baseline")
    right = ax.bar([x + width / 2 for x in positions], table["Deception fingerprint"], width, label="Deception fingerprint")
    ax.set_title(f"SignalShield Africa: {split_name.capitalize()} split evaluation")
    ax.set_ylabel("Score (%)")
    ax.set_ylim(0, 105)
    ax.set_xticks(positions)
    ax.set_xticklabels(labels)
    ax.legend()
    ax.grid(axis="y", alpha=0.25)

    for bars in (left, right):
        ax.bar_label(bars, fmt="%.1f%%", padding=3, fontsize=9)

    fig.tight_layout()
    fig.savefig(output_path, dpi=220)
    plt.close(fig)


def print_summary(summary: pd.DataFrame, split_name: str, base: dict, fingerprint: dict) -> None:
    shown = summary.copy()
    shown["Keyword baseline"] = shown["Keyword baseline"].map(lambda value: f"{value * 100:.1f}%")
    shown["Deception fingerprint"] = shown["Deception fingerprint"].map(lambda value: f"{value * 100:.1f}%")
    print(f"\n{split_name.upper()} SPLIT RESULTS")
    print(shown[["Metric", "Keyword baseline", "Deception fingerprint"]].to_string(index=False))
    print("High/Critical threshold confusion matrices:")
    print(f"  Keyword baseline: TP={base['TP']}, FP={base['FP']}, FN={base['FN']}, TN={base['TN']}")
    print(f"  Deception fingerprint: TP={fingerprint['TP']}, FP={fingerprint['FP']}, FN={fingerprint['FN']}, TN={fingerprint['TN']}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate SignalShield Africa final synthetic benchmark.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET, help="CSV benchmark path.")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help="Folder for outputs.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    if not args.dataset.exists():
        raise FileNotFoundError(f"Dataset not found: {args.dataset}")

    data = pd.read_csv(args.dataset)
    required_columns = {
        "split", "id", "campaign_id", "channel", "text", "gold_label",
        "gold_severity", "gold_category", "gold_action",
    }
    missing = required_columns.difference(data.columns)
    if missing:
        raise ValueError(f"Dataset is missing required columns: {sorted(missing)}")

    split_values = set(data["split"].dropna().unique())
    expected_splits = {"development", "heldout"}
    if not expected_splits.issubset(split_values):
        raise ValueError(f"Expected splits {sorted(expected_splits)}, found {sorted(split_values)}")

    # Make dataset provenance auditable.
    file_hash = hashlib.sha256(args.dataset.read_bytes()).hexdigest()
    (output_dir / "dataset_sha256.txt").write_text(
        f"Dataset: {args.dataset.name}\nSHA-256: {file_hash}\nRows: {len(data)}\n",
        encoding="utf-8",
    )

    # Apply both methods once; do not alter the rule functions after inspecting
    # held-out results if you want to retain the split's intended role.
    for prefix, function in [("baseline", keyword_baseline), ("fingerprint", deception_fingerprint)]:
        outputs = data["text"].apply(function).apply(pd.Series).add_prefix(f"{prefix}_")
        data = pd.concat([data, outputs], axis=1)

    all_summaries: list[pd.DataFrame] = []
    confusion_lines = [
        "SignalShield Africa final benchmark",
        "High/Critical threshold confusion matrices",
        f"Dataset SHA-256: {file_hash}",
        "",
    ]

    for split_name in ["development", "heldout"]:
        subset = data.loc[data["split"].eq(split_name)].copy()
        summary, base, fingerprint = evaluate_split(subset, split_name)
        all_summaries.append(summary)
        print_summary(summary, split_name, base, fingerprint)
        create_chart(summary, split_name, output_dir / f"{split_name}_performance_chart.png")

        confusion_lines.extend(
            [
                split_name.upper(),
                f"Keyword baseline: TP={base['TP']}, FP={base['FP']}, FN={base['FN']}, TN={base['TN']}",
                f"Deception fingerprint: TP={fingerprint['TP']}, FP={fingerprint['FP']}, FN={fingerprint['FN']}, TN={fingerprint['TN']}",
                "",
            ]
        )

    # "All" is supplemental only. Held-out metrics should be the main reported results.
    combined_summary, combined_base, combined_fingerprint = evaluate_split(data, "all")
    all_summaries.append(combined_summary)
    create_chart(combined_summary, "combined (supplementary)", output_dir / "combined_performance_chart.png")
    print_summary(combined_summary, "combined (supplementary)", combined_base, combined_fingerprint)

    metrics = pd.concat(all_summaries, ignore_index=True)
    metrics_percent = metrics.copy()
    metrics_percent["Keyword baseline"] = (metrics_percent["Keyword baseline"] * 100).round(1)
    metrics_percent["Deception fingerprint"] = (metrics_percent["Deception fingerprint"] * 100).round(1)

    metrics_percent.to_csv(output_dir / "metrics_by_split.csv", index=False)
    data.to_csv(output_dir / "per_message_predictions.csv", index=False)
    (output_dir / "confusion_matrices.txt").write_text("\n".join(confusion_lines), encoding="utf-8")

    heldout = metrics_percent.loc[metrics_percent["split"].eq("heldout")]
    heldout.to_csv(output_dir / "heldout_metrics_for_report.csv", index=False)

    report_note = """Reporting guidance

Use the held-out split as the main reported result. State that:
- the benchmark is fictional, redacted and author-created;
- the development split was intended for rule design;
- the held-out split evaluates wording variation after rules were frozen;
- both splits are synthetic, so this is not independent external validation;
- results demonstrate controlled feasibility, not real-world deployment performance.

Do not claim that the system detects AI authorship, proves fraud, or should
automatically block customer accounts.
"""
    (output_dir / "reporting_guidance.txt").write_text(report_note, encoding="utf-8")

    print("\nOutput files:")
    for path in [
        output_dir / "metrics_by_split.csv",
        output_dir / "heldout_metrics_for_report.csv",
        output_dir / "per_message_predictions.csv",
        output_dir / "confusion_matrices.txt",
        output_dir / "development_performance_chart.png",
        output_dir / "heldout_performance_chart.png",
        output_dir / "combined_performance_chart.png",
        output_dir / "dataset_sha256.txt",
        output_dir / "reporting_guidance.txt",
    ]:
        print(f"  {path}")

    print("\nImportant note:")
    print("  Report held-out results as the main outcome. This remains a controlled,")
    print("  fictional and author-created benchmark, not a real-world validation study.")


if __name__ == "__main__":
    main()
