FROM python:3.12-slim
WORKDIR /app
COPY game-parts/ /tmp/game-parts/
RUN cat /tmp/game-parts/*.txt > /app/Sonic_World_FighterZ_83.html \
    && echo '78207738fbfe333186910897eb8b8d4832341b9a2995ea82cb838724c74e92ee  /app/Sonic_World_FighterZ_83.html' | sha256sum -c - \
    && rm -rf /tmp/game-parts
COPY server.py requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt && python -m py_compile server.py
ENV PORT=8080 SWF_DB=/app/data/swf.sqlite3 SWF_SECURE_COOKIE=1
EXPOSE 8080
CMD ["python", "-c", "import os; from pathlib import Path; p=Path('/app/data'); p.mkdir(exist_ok=True); os.chown(p,65534,65534); os.setgroups([]); os.setgid(65534); os.setuid(65534); os.execv('/usr/local/bin/python',['python','/app/server.py','--host','0.0.0.0'])"]
