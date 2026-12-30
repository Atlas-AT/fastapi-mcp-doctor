from fastapi import Depends, FastAPI
from fastmcp.server.auth import StaticTokenVerifier

def require_key(): ...

app = FastAPI(dependencies=[Depends(require_key)])
mcp = app.mcp(auth=StaticTokenVerifier(tokens={}))

@mcp.tool
def get_stock(item: str) -> dict:
    return {"stock": 5}
