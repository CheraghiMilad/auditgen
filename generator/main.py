#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
from pathlib import Path

# Base directory of the project (assuming this file is located in auditgen/generator/)
BASE_DIR = Path(__file__).resolve().parent.parent

def load_json(relative_path: str):
    """
    Load a JSON file relative to BASE_DIR
    """
    path = BASE_DIR / relative_path
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    with path.open(encoding="utf-8") as f:
        return json.load(f)

def generate_rules(profile: dict, db: dict) -> list[str]:
    """
    Rule generation logic based on services, techniques, and subtechniques
    Combines three phases: service-based, technique-based, subtechnique-based
    """
    seen = set()
    out = []

    # 1. Service-based rules
    for svc in profile.get("services", []):
        for tech_id, tech in db.items():
            # Service-specific rules for the main technique
            for rule in tech.get("service_rules", {}).get(svc, []):
                text = rule["rule"]
                if text not in seen:
                    out.append(f"# Technique: {tech_id}\n{text}  # {rule['explanation']}")
                    seen.add(text)
            # Service-specific rules for subtechniques
            for sub_id, sub in tech.get("subtechniques", {}).items():
                for rule in sub.get("service_rules", {}).get(svc, []):
                    text = rule["rule"]
                    if text not in seen:
                        out.append(f"# Subtechnique: {sub_id}\n{text}  # {rule['explanation']}")
                        seen.add(text)

    # 2. Technique-based rules (includes general and all subtechniques)
    for tech_id in profile.get("techniques", []):
        tech = db.get(tech_id, {})
        # General rules for the main technique
        for rule in tech.get("general_rules", []):
            text = rule["rule"]
            if text not in seen:
                out.append(f"# Technique: {tech_id}\n{text}  # {rule['explanation']}")
                seen.add(text)
        # All subtechniques of the main technique
        for sub_id, sub in tech.get("subtechniques", {}).items():
            for rule in sub.get("general_rules", []):
                text = rule["rule"]
                if text not in seen:
                    out.append(f"# Subtechnique: {sub_id}\n{text}  # {rule['explanation']}")
                    seen.add(text)

    # 3. Subtechnique-based rules (only the selected subtechniques)
    for sub_id in profile.get("subtechniques", []):
        # Search through all techniques to find the matching subtechnique
        for tech_id, tech in db.items():
            subs = tech.get("subtechniques", {})
            if sub_id in subs:
                sub = subs[sub_id]
                for rule in sub.get("general_rules", []):
                    text = rule["rule"]
                    if text not in seen:
                        out.append(f"# Subtechnique: {sub_id}\n{text}  # {rule['explanation']}")
                        seen.add(text)

    return out

def save_rules(rules: list[str], output_relative: str = "output/audit.rules"):
    """
    Save the generated rules to output/audit.rules
    """
    out_path = BASE_DIR / output_relative
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        f.write("\n".join(rules))
    print(f"[+] Generated {len(rules)} rules → {out_path}")

def main():
    # Load the JSON files
    profile = load_json("data/profile.json")
    db       = load_json("data/techniques.json")

    # Generate and save the rules
    rules = generate_rules(profile, db)
    save_rules(rules)

if __name__ == "__main__":
    main()
