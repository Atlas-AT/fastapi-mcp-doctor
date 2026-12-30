from fastapi import Depends, FastAPI

def require_key(): ...

app = FastAPI(dependencies=[Depends(require_key)])
mcp = app.mcp()

@mcp.tool
def get_stock(item: str) -> dict:
    return {"stock": 5}
