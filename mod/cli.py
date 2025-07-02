# mod/cli.py
import argparse

def parse_args():
    parser = argparse.ArgumentParser(description="Audit rules generator")
    parser.add_argument('-s'                , '--service'       , help='Filter by service')
    parser.add_argument('-t'                , '--technique'     , help='Filter by technique')
    parser.add_argument('-st'               , '--sub_technique' , help='Filter by sub-technique')
    parser.add_argument('-ta'               , '--tactic'        , help='Filter by tactic')
    parser.add_argument('-o'                , '--output'        , default='audit.rules', help='Output file')
    parser.add_argument('-l'                , '--list'          , choices=['services', 'tactics', 'techniques'], help='List available items')
    parser.add_argument('--exclude-noisy'                       , action='store_true', help='Exclude noisy rules')
    parser.add_argument('--data-dir'                            , default='data', help='Directory containing yaml files')
    parser.add_argument('--type'                                , choices=['watch', 'syscall', 'all'], default='all', help='Filter rules by type')
    return parser.parse_args()