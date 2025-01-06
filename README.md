# dockerfile-layer-auditor

A Python CLI that scans Dockerfiles and flags layer ordering mistakes that bust the build cache

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

## Features

- Detects broad COPY/ADD instructions placed before package installs (pip, npm, apt) and suggests copying lockfiles first
- Flags RUN apt-get update and install split into separate layers, and missing cache cleanup
- Prints a color-coded report with line numbers and a cache-efficiency score, and exits with a nonzero code for CI pipelines
