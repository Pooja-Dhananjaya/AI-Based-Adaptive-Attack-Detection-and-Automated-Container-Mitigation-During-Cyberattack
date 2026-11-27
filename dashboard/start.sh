#!/bin/bash
cd /home/team36/MTG/dashboard
python3 -c "import flask, requests" 2>/dev/null || pip install --break-system-packages -q -r requirements.txt 2>/dev/null
python3 app.py
