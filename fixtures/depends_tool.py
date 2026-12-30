from fastapi import Depends, FastAPI

def require_key(): ...

app = FastAPI()
mcp = app.mcp(auth=object())

@mcp.tool
def whoami(user: str = Depends(require_key)) -> dict:
    return {"user": user}
