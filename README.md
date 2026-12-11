# Sonic World FighterZ V83

The 17 numbered files in game-parts/ reconstruct the original HTML exactly. Docker builds and verifies the SHA-256 checksum before starting the Python account and multiplayer server. Deploy this private repository on Railway, with one replica, HTTPS, and a persistent volume mounted at /app/data. The app listens on PORT (default 8080). Do not expose the database or commit player data. The public game is served by the backend, not GitHub Pages. Client-side rewards are not anti-cheat protected. Live deployment must be verified before inviting players.
