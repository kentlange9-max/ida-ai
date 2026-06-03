import re
import json

import re
import json

tests = [
    '{"ea": 0x3112704, "size": 0x2000}',
    '{"list": [0x123, 0xABC], "str": "0x123"}',
    '{"key":0x1A}',
    '{"thoughts": "when a2 == 0x20000 (HEADERS_AVAILABLE), we see 0x40000", "ea": 0x123}'
]

for t in tests:
    t2 = re.sub(r'([\[,:{]\s*)(0x[0-9a-fA-F]+)\b', r'\1"\2"', t)
    print("Original:", t)
    print("Replaced:", t2)
    try:
        json.loads(t2)
        print("Valid JSON!")
    except Exception as e:
        print("Error:", e)
    print()

