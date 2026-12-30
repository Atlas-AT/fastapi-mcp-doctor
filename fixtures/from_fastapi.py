from fastapi import Depends, FastAPI
from fastmcp import FastMCP

def require_key(): ...

app = FastAPI(dependencies=[Depends(require_key)])
mcp = FastMCP.from_fastapi(app)
