#!/usr/bin/env python3
"""Run VisionPsy2 via llama.cpp llama-mtmd-cli; print raw answer to stdout.
Env: VISIONPSY_BIN, VISIONPSY_MODEL, VISIONPSY_MMPROJ, SCREENSHOT_GUARDIAN_PROMPT"""
import argparse, os, subprocess, sys
from pathlib import Path
p=argparse.ArgumentParser(); p.add_argument("--image",required=True); a=p.parse_args()
base=Path(__file__).resolve().parents[2]/"hidden_files"
bin_=os.environ.get("VISIONPSY_BIN",str(base/"llama.cpp/build/bin/llama-mtmd-cli"))
model=os.environ.get("VISIONPSY_MODEL",str(base/"models/VisionPsy2-850M-q4_k_m-imat.gguf"))
mmproj=os.environ.get("VISIONPSY_MMPROJ",str(base/"models/mmproj-VisionPsy2-850M-q8.gguf"))
prompt=os.environ.get("SCREENSHOT_GUARDIAN_PROMPT","")
if not prompt:
    sys.path.insert(0,str(Path(__file__).parent)); from guardian.prompt import build_prompt; prompt=build_prompt()
cmd=[bin_,"-m",model,"--mmproj",mmproj,"--image",a.image,"-p",prompt,"--temp","0","-n","512","-c","3072","-t","2","--image-min-tokens","512","--image-max-tokens","1024","--no-warmup"]
r=subprocess.run(cmd,capture_output=True,text=True)
sys.stderr.write(r.stderr)
# mtmd-cli prints answer after prompt echo; extract from first { if present
out=r.stdout
i=out.find("{")
print(out[i:] if i>=0 else out)
sys.exit(r.returncode)
