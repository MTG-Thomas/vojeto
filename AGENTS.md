# Repository guidance

## Secrets

The local ggshield secret gate was retired on 2026-12-02 by owner decision.
This repository has no CI secret scan; secret protection relies on GitHub secret
scanning with push protection, the external GitGuardian Security Checks pull
request check and review. Never commit credentials.
