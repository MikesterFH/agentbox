# Entry file for `mitmdump -s`: mitmproxy loads it as a script, so no relative imports.
from agentbox.addon import from_env

addons = [from_env()]
