router = APIRouter(dependencies=[Depends(require_auth)])


@router.post("/items")
def create_item(name: str):
    return {"created": name}
