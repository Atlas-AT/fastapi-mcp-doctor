from fastapi import Depends, FastAPI

def require_key(): ...

app = FastAPI(dependencies=[Depends(require_key)])
mcp = app.mcp()

@app.middleware("http")
async def check_key(request, call_next):
    return await call_next(request)
