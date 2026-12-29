"""Write only a boolean routing decision and the current attempt to GitHub."""
import http.client
import json
import os
import sys
from contextlib import closing


def decide():
    env = os.environ
    request = {
        "job": env["FLEET_ROUTE_JOB"],
        "repository": env["GITHUB_REPOSITORY"],
        "run_id": int(env["GITHUB_RUN_ID"]),
        "attempt": int(env["GITHUB_RUN_ATTEMPT"]),
    }
    headers = {
        "Authorization": "Bearer " + env["FLEET_ROUTE_TOKEN"],
        "Content-Type": "application/json",
    }
    with closing(http.client.HTTPSConnection(env["FLEET_ROUTE_HOST"], timeout=8)) as client:
        client.request("POST", "/v1/github/route", json.dumps(request), headers)
        response = client.getresponse()
        if response.status != 200:
            raise ValueError(f"routing returned HTTP {response.status}")
        decision = json.loads(response.read(2048))
        if not isinstance(decision, dict) or type(decision.get("hosted")) is not bool:
            raise ValueError("invalid routing decision")
        return decision["hosted"]


if __name__ == "__main__":
    try:
        hosted = decide()
    except (OSError, http.client.HTTPException, KeyError, ValueError):
        print("::warning::Fleet route unavailable. Keeping the Fleet label.", file=sys.stderr)
        hosted = False
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"hosted={str(hosted).lower()}", file=output)
        print(f"attempt={int(os.environ['GITHUB_RUN_ATTEMPT'])}", file=output)
