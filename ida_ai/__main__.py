"""Entry point: python -m ida_ai [instance_id]

Supports up to 5 concurrent instances:
  python -m ida_ai      # instance 1 (default)
  python -m ida_ai 2    # instance 2
  python -m ida_ai 3    # instance 3
  ...
Each instance can run a different task (ask, freeroam, rebuild, etc.)
against the same IDA server simultaneously.
"""
import sys
from .cli import run

# Parse instance ID from command line
instance_id = 1
if len(sys.argv) > 1:
    try:
        n = int(sys.argv[1])
        if 1 <= n <= 5:
            instance_id = n
        else:
            print(f"Instance ID must be 1-5, got {n}")
            sys.exit(1)
    except ValueError:
        pass  # not a number, ignore

run(instance_id=instance_id)
