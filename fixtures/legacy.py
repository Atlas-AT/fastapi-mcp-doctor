from fastapi import Depends, FastAPI
from fastapi_mcp import FastApiMCP

def require_key(): ...

app = FastAPI(dependencies=[Depends(require_key)])
mcp = FastApiMCP(app)
mcp.mount()
