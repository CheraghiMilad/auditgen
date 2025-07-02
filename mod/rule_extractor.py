
# mod/rule_extractor.py
from typing import List, Dict

def extract_rules(yaml_data: Dict, rule_type: str) -> List[str]:
    rules = []
    if rule_type in ('watch', 'all'):
        rules.extend(yaml_data.get('watch_rules', []))
    if rule_type in ('syscall', 'all'):
        rules.extend(yaml_data.get('syscall_rules', []))
    return rules

