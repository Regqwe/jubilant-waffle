"""Thin stdio-to-HTTP JSON-RPC bridge for ZeroNoise MCP Server (for Antigravity / IDE clients)."""

from __future__ import annotations

import json
import sys

import httpx

from zeronoise.adapters.dpapi_secrets import SecretManager, WindowsDpapiBackend
from zeronoise.config import ConfigManager


def main() -> int:
    cfg_mgr = ConfigManager()
    rt = cfg_mgr.get_runtime()
    backend = WindowsDpapiBackend(cfg_mgr.data_dir)
    secret_mgr = SecretManager(
        backend,
        env_engine_keys=cfg_mgr.env.effective_engine_keys(),
        env_api_token=cfg_mgr.env.api_token,
    )
    token = secret_mgr.get_or_create_api_token()
    mcp_url = f"http://{rt.host}:{rt.port}/mcp"

    with httpx.Client(trust_env=False, timeout=15.0) as client:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except ValueError:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue

            is_notification = isinstance(req, dict) and "id" not in req
            try:
                resp = client.post(
                    mcp_url,
                    headers={"X-ZeroNoise-Token": token},
                    json=req,
                )
                if is_notification:
                    continue
                if resp.status_code == 200:
                    sys.stdout.write(json.dumps(resp.json(), ensure_ascii=False) + "\n")
                else:
                    sys.stdout.write(
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": req.get("id") if isinstance(req, dict) else None,
                                "error": {"code": -32001, "message": f"Core HTTP {resp.status_code}"},
                            },
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
            except Exception as exc:
                if not is_notification:
                    sys.stdout.write(
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": req.get("id") if isinstance(req, dict) else None,
                                "error": {"code": -32002, "message": f"Core unreachable: {exc}"},
                            },
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
