
# mod/filters.py
from typing import Optional, Dict
import argparse

def matches_filters(tactic: str, technique: str, sub_technique: Optional[str], yaml_data: Dict, args: argparse.Namespace) -> bool:
    if args.tactic:
        tac_filter = args.tactic.strip()
        if tac_filter.upper().startswith('TA'):
            if tactic != tac_filter.upper():
                return False
        else:
            display_name = yaml_data.get('display_name', '').lower()
            if tac_filter.lower() not in display_name:
                return False

    if args.technique and technique != args.technique.upper():
        return False

    if args.sub_technique and (sub_technique is None or sub_technique.upper() != args.sub_technique.upper()):
        return False

    if args.service:
        services = yaml_data.get('services', [])
        services_lower = [s.lower() for s in services]
        if args.service.lower() not in services_lower:
            return False

    if args.exclude_noisy and yaml_data.get('noisy', False):
        return False

    return True
