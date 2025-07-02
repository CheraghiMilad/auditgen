# __main__.py

import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(message)s'
)

from mod.cli import parse_args
from mod.lister import list_unique_items
from mod.processor import process_files


def main():
    args = parse_args()

    if args.list:
        items = list_unique_items(args.data_dir, args.list)
        for item in items:
            print(item)
        return

    process_files(args)


if __name__ == "__main__":
    main()