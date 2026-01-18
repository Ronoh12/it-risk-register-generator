#!/usr/bin/env python3
import json
import os
from datetime import datetime
from typing import List, Dict, Any


def calculate_risk(impact: int, likelihood: int) -> Dict[str, Any]:
    score = impact * likelihood

    if score >= 16:
        level = "HIGH"
    elif score >= 8:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {"score": score, "level": level}


def load_risks(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def generate_register(risks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    register: List[Dict[str, Any]] = []

    for r in risks:
        risk_calc = calculate_risk(int(r["impact"]), int(r["likelihood"]))

        register.append({
            "asset": r["asset"],
            "threat": r["threat"],
            "vulnerability": r["vulnerability"],
            "impact": int(r["impact"]),
            "likelihood": int(r["likelihood"]),
            "risk_score": risk_calc["score"],
            "risk_level": risk_calc["level"],
            "risk_owner": r.get("risk_owner", "Unassigned"),
            "treatment": r.get("treatment", "REVIEW"),
            "existing_controls": r.get("existing_controls", []),
            "recommended_controls": r.get("recommended_controls", []),
        })

    # Sort highest risk first (by score)
    register.sort(key=lambda x: x["risk_score"], reverse=True)
    return register


def write_markdown(register: List[Dict[str, Any]], out_path: str) -> None:
    lines: List[str] = []
    lines.append("# 📋 IT Risk Register\n")
    lines.append(f"- Generated: `{datetime.now().isoformat()}`\n")

    lines.append("| Asset | Threat | Vulnerability | Impact | Likelihood | Score | Level | Owner | Treatment |")
    lines.append("|---|---|---|---:|---:|---:|---|---|---|")

    for r in register:
        lines.append(
            f"| {r['asset']} | {r['threat']} | {r['vulnerability']} | "
            f"{r['impact']} | {r['likelihood']} | {r['risk_score']} | {r['risk_level']} | "
            f"{r['risk_owner']} | {r['treatment']} |"
        )

    lines.append("\n---\n")
    lines.append("## 🛡 Recommended Controls\n")

    for r in register:
        lines.append(f"### {r['asset']} — {r['risk_level']} Risk")
        if r["recommended_controls"]:
            for c in r["recommended_controls"]:
                lines.append(f"- {c}")
        else:
            lines.append("- (No recommendations provided)")
        lines.append("")

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main() -> None:
    input_path = "data/sample_risks.json"
    os.makedirs("reports", exist_ok=True)

    risks = load_risks(input_path)
    register = generate_register(risks)

    with open("reports/risk_register.json", "w", encoding="utf-8") as f:
        json.dump(register, f, indent=2)

    write_markdown(register, "reports/risk_register.md")

    print("✅ IT Risk Register generated")
    print("- reports/risk_register.md")
    print("- reports/risk_register.json")


if __name__ == "__main__":
    main()

