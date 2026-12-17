from fastapi.responses import RedirectResponse
import logging
from pydantic import BaseModel, SecretStr
import sqlite3
#Solo para comprobar que funciona el action 
from fastapi import FastAPI, HTTPException, Request

app = FastAPI(title="Aplicaciones Seguras UTP")
@app.get("/", include_in_schema=False)
def inicio():
    return RedirectResponse(url="/docs", status_code=307)

@app.get("/health")
def health():
    return {"status": "ok"}
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)

    csp = "default-src 'self'"
    if request.url.path == "/docs":
        csp += (
            "; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net"
            "; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net"
            "; img-src 'self' data: https://fastapi.tiangolo.com"
        )

    response.headers["Content-Security-Policy"] = csp
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"

    return response

# Esto es un comnetario de prueba para subir a github
def build_catalog():
    with sqlite3.connect(":memory:") as database:
        database.execute("CREATE TABLE modulos (id INTEGER PRIMARY KEY, nombre TEXT)")
        database.executemany(
            "INSERT INTO modulos VALUES (?, ?)",
            [(1, "Análisis estático"), (2, "Revisión de código"), (3, "Despliegue seguro")],
        )
        return database


def module_payload(row, ignored_option=None):
    unused_label = "Catálogo académico"
    if row[0] == 1:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}
    else:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


@app.get("/modulos")
def list_modules():
    database = build_catalog()
    try:
        rows = database.execute("SELECT id, nombre FROM modulos ORDER BY id").fetchall()
        return [module_payload(row) for row in rows]
    finally:
        database.close()


@app.get("/modulos/{module_id}")
def get_module(module_id: int):
    database = build_catalog()
    try:
        row = database.execute(
            "SELECT id, nombre FROM modulos WHERE id = ?", (module_id,)
        ).fetchone()
    finally:
        database.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Módulo inexistente")
    return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s"
)

log = logging.getLogger("seguridad")


class LoginAttempt(BaseModel):
    usuario: str
    password: SecretStr


@app.post("/login")
def login(datos: LoginAttempt):
    log.warning("login_fallido ruta=/login")
    raise HTTPException(
        status_code=401,
        detail="Credenciales invalidas"
    )

