"""python -m logai.hosted: serve the hosted web app (and its background worker) with uvicorn."""
import logging
import os

import uvicorn

from .web import create_app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    uvicorn.run(create_app(), host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8000")),
                proxy_headers=True, forwarded_allow_ips="*", log_level="info", access_log=False)


if __name__ == "__main__":
    main()
