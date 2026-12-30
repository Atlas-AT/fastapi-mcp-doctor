from typing import Annotated
from fastapi import FastAPI, Header

app = FastAPI()
mcp = app.mcp(auth=object())

@mcp.tool
def whoami(x_api_key: Annotated[str | None, Header()] = None) -> dict:
    return {"key": x_api_key}
