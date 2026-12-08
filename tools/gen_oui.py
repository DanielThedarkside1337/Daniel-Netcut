"""Compact IEEE MA-L OUI list into a lookup table the app can load at startup.

Regenerate with:
    curl -sS -o /tmp/oui.csv https://standards-oui.ieee.org/oui/oui.csv
    python tools/gen_oui.py /tmp/oui.csv
"""
import csv
import re
import sys

SRC = sys.argv[1] if len(sys.argv) > 1 else 'oui.csv'
OUT = r'NetControl/Data/oui.tsv'

TRAIL = {
    "co", "ltd", "limited", "inc", "incorporated", "corporation", "corp", "llc", "l.l.c",
    "gmbh", "ag", "sa", "spa", "bv", "nv", "pte", "pt", "oy", "ab", "as", "sas", "srl", "kk",
    "technologies", "technology", "communications", "communication", "electronics", "electronic",
    "industries", "industry", "holdings", "holding", "group", "solutions", "systems", "system",
    "networks", "network", "semiconductor", "semiconductors", "corporate", "international",
    "mobile", "telecommunication", "telecommunications", "device", "devices", "broadband",
    "entertainment", "trading", "foundation", "computer", "computers", "digital",
    "branch", "division", "subsidiary", "operation", "operations", "plant", "factory",
    "office", "dept", "department", "centre", "center",
}
LEAD = {
    "guangdong", "shenzhen", "hangzhou", "beijing", "shanghai", "dongguan", "jiangsu", "fujian",
    "xiamen", "huizhou", "ningbo", "wuhan", "chengdu", "zhuhai", "tianjin", "suzhou", "zhejiang",
    "chongqing", "wuxi", "nanjing", "qingdao", "foshan", "zhongshan",
}


def shorten(name: str) -> str:
    n = re.sub(r"\([^)]*\)", " ", name)
    n = re.sub(r"[,;]", " ", n)
    n = re.sub(r"\s+", " ", n).strip()

    words = n.split(" ")
    while len(words) > 1:
        last = words[-1].lower().split(".")[0]      # "Ltd.Dongguan" and "Co.," both reduce to their head
        if (last in TRAIL or last in LEAD) and len(" ".join(words[:-1])) >= 3:
            words.pop()
        else:
            break

    if len(words) > 1 and words[0].lower() in LEAD and len(" ".join(words[1:])) >= 4:
        words = words[1:]

    return " ".join(words).strip(" .")[:26]


rows = []
with open(SRC, newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle):
        if row["Registry"] != "MA-L":          # 24-bit OUIs only: that is all an ARP table gives us
            continue
        assignment = row["Assignment"].strip().upper()
        if len(assignment) != 6:
            continue
        name = shorten(row["Organization Name"])
        if not name:
            continue
        rows.append((assignment, name))

with open(OUT, "w", encoding="utf-8", newline="\n") as handle:
    for assignment, name in rows:
        handle.write(f"{assignment}\t{name}\n")

print(f"wrote {len(rows)} OUIs -> {OUT}")
table = dict(rows)
for prefix in ("2CD066", "F61EA2", "58D9D5", "94B3F7", "1A6294", "001A11", "5C2EDB", "286FB9"):
    print(f"  {prefix} -> {table.get(prefix)}")
