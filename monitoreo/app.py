# app.py - API Telemonitoreo de gestantes con hipertensión (FastAPI + PostgreSQL/Neon)
import os, secrets, string, hashlib, hmac, random, unicodedata
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from typing import Optional, Literal, List

from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
import psycopg2, psycopg2.errors
from psycopg2.extras import RealDictCursor

app = FastAPI(title="API Telemonitoreo Gestantes")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

DATABASE_URL = os.environ["DATABASE_URL"]   # la cadena de conexión de Neon, SOLO como variable de entorno
HORAS_SESION = 8
ALFANUM = string.ascii_letters + string.digits


@contextmanager
def tx():
    try:
        conn = psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)
    except Exception:
        raise HTTPException(500, "No se pudo conectar a la base de datos.")
    cur = conn.cursor()
    try:
        yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
        conn.close()


def hash_pw(p, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100_000).hex()


def check_pw(p, guardado):
    return hmac.compare_digest(hash_pw(p, guardado.split("$")[0]), guardado)


def auth(cur, authorization, *roles):
    token = (authorization or "").replace("Bearer ", "")
    cur.execute("""SELECT u.* FROM sesion_token s JOIN usuario u ON u.id=s.id_usuario
                   WHERE s.token=%s AND s.expira > now()""", (token,))
    u = cur.fetchone()
    if not u:
        raise HTTPException(401, "Sesión inválida o expirada.")
    if roles and u["rol"] not in roles:
        raise HTTPException(403, "Acceso no autorizado.")
    u.pop("contrasena")
    return u


def paciente_de(cur, u, pid=None):
    """Paciente a la que el usuario tiene acceso: la propia, la de su familiar o una de las del doctor."""
    if u["rol"] == "paciente":
        pid = u["id"]
    elif u["rol"] == "familiar":
        pid = u["id_paciente"]
    cur.execute("SELECT * FROM usuario WHERE id=%s AND rol='paciente'", (pid,))
    p = cur.fetchone()
    if not p or (u["rol"] == "doctor" and p["id_doctor"] != u["id"]):
        raise HTTPException(404, "Paciente no encontrada.")
    return p


def generar_credenciales(cur, nombre, apellido):
    limpio = lambda s: "".join(c for c in unicodedata.normalize("NFD", s.lower()) if c.isalnum() and ord(c) < 128)
    base = limpio(nombre)[:1] + limpio(apellido.split()[0])
    while True:
        usuario = base + str(random.randint(100, 999))
        cur.execute("SELECT 1 FROM usuario WHERE usuario=%s", (usuario,))
        if not cur.fetchone():
            return usuario, "".join(secrets.choice(ALFANUM) for _ in range(10))


def insertar(cur, rol, p, usuario, pw, id_doctor=None, id_paciente=None, semanas=None):
    try:
        cur.execute("""INSERT INTO usuario (rol,nombre,apellido,fecha_nacimiento,carnet,celular,usuario,contrasena,
                       id_doctor,id_paciente,semanas) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (rol, p.nombre.strip(), p.apellido.strip(), p.fecha_nacimiento, p.carnet.strip(), p.celular,
                     usuario, pw, id_doctor, id_paciente, semanas))
    except psycopg2.errors.UniqueViolation:
        raise HTTPException(400, "Ya existe una persona con ese carnet o usuario.")


def crear_alerta(cur, pid, tipo, mensaje):
    cur.execute("INSERT INTO alerta (id_paciente,tipo,mensaje) VALUES (%s,%s,%s)", (pid, tipo, mensaje))


def clasificar(d):
    """Semáforo del documento (sección 6.5)."""
    if d.sistolica >= 160 or d.diastolica >= 110 or d.spo2 < 92 or (d.sintomas and d.intensos):
        return "rojo"
    if d.sistolica >= 140 or d.diastolica >= 90 or d.spo2 < 95 or d.sintomas:
        return "amarillo"
    return "verde"


# ------------------------------------------------------------------ modelos
class Persona(BaseModel):
    nombre: str
    apellido: str
    carnet: str
    celular: Optional[str] = ""
    fecha_nacimiento: Optional[date] = None

class PrimerDoctor(Persona):
    usuario: str
    contrasena: str

class Nuevo(Persona):
    tipo: Literal["paciente", "familiar"]
    semanas: Optional[int] = Field(None, ge=1, le=42)
    id_paciente: Optional[int] = None

class Login(BaseModel):
    usuario: str
    contrasena: str

class Medicion(BaseModel):
    sistolica: int = Field(ge=60, le=260)
    diastolica: int = Field(ge=30, le=160)
    fc: int = Field(ge=30, le=220)
    spo2: int = Field(ge=50, le=100)
    peso: Optional[float] = Field(None, ge=20, le=250)
    sintomas: List[str] = []
    intensos: bool = False

class Emergencia(BaseModel):
    carnet: str

class Texto(BaseModel):
    texto: str


# ------------------------------------------------------------------ sesión
@app.get("/")
def inicio():
    return FileResponse(Path(__file__).parent / "index.html")


@app.get("/api/check-doctor")
def check_doctor():
    with tx() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM usuario WHERE rol='doctor'")
        return {"hay": cur.fetchone()["n"] > 0}


@app.post("/api/first-doctor")
def primer_doctor(d: PrimerDoctor):
    with tx() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM usuario WHERE rol='doctor'")
        if cur.fetchone()["n"] > 0:
            raise HTTPException(403, "Ya existe un doctor.")
        insertar(cur, "doctor", d, d.usuario.strip(), hash_pw(d.contrasena))
    return {"status": "ok"}


@app.post("/api/login")
def login(d: Login):
    with tx() as cur:
        cur.execute("SELECT * FROM usuario WHERE usuario=%s", (d.usuario.strip(),))
        u = cur.fetchone()
        if not u or not check_pw(d.contrasena, u["contrasena"]):
            raise HTTPException(401, "Usuario o contraseña incorrectos.")
        cur.execute("DELETE FROM sesion_token WHERE expira < now()")
        token = "".join(secrets.choice(ALFANUM) for _ in range(48))
        cur.execute(f"INSERT INTO sesion_token (token,id_usuario,expira) VALUES (%s,%s, now() + INTERVAL '{HORAS_SESION} hours')",
                    (token, u["id"]))
    return {"token": token}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(None)):
    with tx() as cur:
        return auth(cur, authorization)


@app.post("/api/logout")
def logout(authorization: Optional[str] = Header(None)):
    with tx() as cur:
        cur.execute("DELETE FROM sesion_token WHERE token=%s", ((authorization or "").replace("Bearer ", ""),))
    return {"status": "ok"}


# ------------------------------------------------------------------ emergencia
@app.post("/api/emergencia")
def emergencia_publica(d: Emergencia):
    """Botón de la pantalla de inicio: la paciente solo escribe su carnet. Avisa al doctor y al familiar."""
    with tx() as cur:
        cur.execute("SELECT id FROM usuario WHERE carnet=%s AND rol='paciente'", (d.carnet.strip(),))
        p = cur.fetchone()
        if not p:
            raise HTTPException(404, "No encontramos una paciente con ese carnet.")
        crear_alerta(cur, p["id"], "emergencia", "Botón de emergencia pulsado desde el inicio de sesión")
    return {"status": "ok"}


@app.post("/api/alerta")
def emergencia_sesion(authorization: Optional[str] = Header(None)):
    with tx() as cur:
        u = auth(cur, authorization, "paciente", "familiar")
        p = paciente_de(cur, u)
        crear_alerta(cur, p["id"], "emergencia", f"Emergencia pulsada por {u['rol']}: {u['nombre']} {u['apellido']}")
    return {"status": "ok"}


@app.get("/api/alertas")
def alertas(authorization: Optional[str] = Header(None)):
    with tx() as cur:
        u = auth(cur, authorization)
        if u["rol"] == "doctor":
            cur.execute("""SELECT a.*, p.nombre, p.apellido, p.celular FROM alerta a JOIN usuario p ON p.id=a.id_paciente
                           WHERE p.id_doctor=%s AND NOT a.atendida ORDER BY a.fecha DESC""", (u["id"],))
        else:
            p = paciente_de(cur, u)
            cur.execute("""SELECT a.*, p.nombre, p.apellido FROM alerta a JOIN usuario p ON p.id=a.id_paciente
                           WHERE a.id_paciente=%s ORDER BY a.fecha DESC LIMIT 10""", (p["id"],))
        return cur.fetchall()


@app.post("/api/alertas/{aid}/atender")
def atender(aid: int, authorization: Optional[str] = Header(None)):
    with tx() as cur:
        u = auth(cur, authorization, "doctor")
        cur.execute("""UPDATE alerta SET atendida=true WHERE id=%s AND id_paciente IN
                       (SELECT id FROM usuario WHERE id_doctor=%s) RETURNING 1""", (aid, u["id"]))
        if not cur.fetchone():
            raise HTTPException(404, "Alerta no encontrada.")
    return {"status": "ok"}


# ------------------------------------------------------------------ doctor
@app.post("/api/personal")
def registrar(d: Nuevo, authorization: Optional[str] = Header(None)):
    with tx() as cur:
        u = auth(cur, authorization, "doctor")
        usuario, clave = generar_credenciales(cur, d.nombre, d.apellido)
        if d.tipo == "paciente":
            insertar(cur, "paciente", d, usuario, hash_pw(clave), id_doctor=u["id"], semanas=d.semanas)
        else:
            if not d.id_paciente:
                raise HTTPException(400, "Elige la paciente a la que acompaña el familiar.")
            paciente_de(cur, u, d.id_paciente)
            insertar(cur, "familiar", d, usuario, hash_pw(clave), id_paciente=d.id_paciente)
    return {"usuario": usuario, "contrasena": clave}


@app.get("/api/pacientes")
def pacientes(authorization: Optional[str] = Header(None)):
    with tx() as cur:
        u = auth(cur, authorization, "doctor")
        cur.execute("""SELECT p.id, p.nombre, p.apellido, p.carnet, p.celular, p.semanas,
              (SELECT nivel FROM medicion m WHERE m.id_paciente=p.id ORDER BY fecha DESC LIMIT 1) AS nivel,
              (SELECT fecha FROM medicion m WHERE m.id_paciente=p.id ORDER BY fecha DESC LIMIT 1) AS ultima
              FROM usuario p WHERE p.rol='paciente' AND p.id_doctor=%s ORDER BY p.nombre""", (u["id"],))
        return cur.fetchall()


@app.post("/api/pacientes/{pid}/indicaciones")
def indicar(pid: int, d: Texto, authorization: Optional[str] = Header(None)):
    with tx() as cur:
        u = auth(cur, authorization, "doctor")
        paciente_de(cur, u, pid)
        cur.execute("INSERT INTO indicacion (id_paciente,id_doctor,texto) VALUES (%s,%s,%s)", (pid, u["id"], d.texto.strip()))
    return {"status": "ok"}


# ------------------------------------------------------------------ paciente / vista compartida
@app.post("/api/mediciones")
def medir(d: Medicion, authorization: Optional[str] = Header(None)):
    with tx() as cur:
        u = auth(cur, authorization, "paciente")
        nivel = clasificar(d)
        cur.execute("""INSERT INTO medicion (id_paciente,sistolica,diastolica,fc,spo2,peso,sintomas,nivel)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (u["id"], d.sistolica, d.diastolica, d.fc, d.spo2, d.peso, ", ".join(d.sintomas) or None, nivel))
        if nivel == "rojo":
            crear_alerta(cur, u["id"], "medicion_roja", f"Medición en rango de urgencia: PA {d.sistolica}/{d.diastolica}, SpO₂ {d.spo2}%, FC {d.fc}")
    return {"nivel": nivel}


@app.get("/api/resumen")
def resumen(pid: Optional[int] = None, authorization: Optional[str] = Header(None)):
    with tx() as cur:
        u = auth(cur, authorization)
        p = paciente_de(cur, u, pid)
        cur.execute("SELECT * FROM medicion WHERE id_paciente=%s ORDER BY fecha DESC LIMIT 30", (p["id"],))
        m = cur.fetchall()
        cur.execute("SELECT * FROM indicacion WHERE id_paciente=%s ORDER BY fecha DESC LIMIT 10", (p["id"],))
        i = cur.fetchall()
    return {"paciente": {k: p[k] for k in ("id", "nombre", "apellido", "semanas", "celular")}, "mediciones": m, "indicaciones": i}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)
