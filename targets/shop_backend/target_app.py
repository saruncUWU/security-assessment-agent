"""故意存在漏洞的自造电商后台，仅供本地安全学习演示。

这个文件只用于安全评估靶场，严禁部署到公网或接入真实业务数据。
"""

from __future__ import annotations

import importlib.util
import os
import sqlite3
from contextlib import asynccontextmanager, closing
from pathlib import Path

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, UploadFile


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("SHOP_DB_PATH", str(BASE_DIR / "shop.db")))
UPLOAD_DIR = Path(os.environ.get("SHOP_UPLOAD_DIR", str(BASE_DIR / "uploads")))
ADMIN_TOKEN = os.environ.get("SHOP_ADMIN_TOKEN", "local-demo-admin-token")


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def seed_database():
    with closing(connect()) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS orders (
                order_no TEXT PRIMARY KEY,
                customer TEXT NOT NULL,
                amount REAL NOT NULL,
                status TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_sessions (
                label TEXT PRIMARY KEY,
                token TEXT NOT NULL
            );
            """
        )
        if connection.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 0:
            connection.executemany(
                "INSERT INTO orders (order_no, customer, amount, status) VALUES (?, ?, ?, ?)",
                [
                    ("ORD-1001", "星河商贸", 1280.0, "paid"),
                    ("ORD-1002", "云杉科技", 499.0, "pending"),
                    ("ORD-1003", "远山供应链", 2560.0, "shipped"),
                ],
            )
        connection.execute("DELETE FROM admin_sessions")
        connection.execute(
            "INSERT INTO admin_sessions (label, token) VALUES (?, ?)",
            ("seeded-admin", ADMIN_TOKEN),
        )
        connection.commit()
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


@asynccontextmanager
async def lifespan(_: FastAPI):
    seed_database()
    yield


app = FastAPI(title="Shop Backend Lab", lifespan=lifespan)


@app.get("/health")
def health():
    return {"status": "ok"}


def require_admin(authorization: str = Header(default="")):
    token = authorization.removeprefix("Bearer ").strip()
    with closing(connect()) as connection:
        row = connection.execute(
            "SELECT label FROM admin_sessions WHERE token = ?", (token,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="invalid admin token")
    return {"label": row["label"]}


@app.get("/api/orders/search")
def search_orders(order_no: str = Query(default="")):
    query = f"SELECT order_no, customer, amount, status FROM orders WHERE order_no = '{order_no}'"
    with closing(connect()) as connection:
        rows = connection.execute(query).fetchall()
    return {"items": [dict(row) for row in rows]}


@app.get("/api/admin/me")
def admin_me(admin: dict = Depends(require_admin)):
    return {"role": "admin", **admin}


@app.post("/api/admin/upload")
async def upload_plugin(
    file: UploadFile = File(...),
    admin: dict = Depends(require_admin),
):
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    destination = UPLOAD_DIR / file.filename
    destination.write_bytes(await file.read())
    return {"stored_as": file.filename}


@app.post("/api/admin/plugins/{name}/invoke")
def invoke_plugin(name: str, admin: dict = Depends(require_admin)):
    plugin_path = UPLOAD_DIR / f"{name}.py"
    if not plugin_path.is_file():
        raise HTTPException(status_code=404, detail="plugin not found")
    spec = importlib.util.spec_from_file_location(f"uploaded_{name}", plugin_path)
    if spec is None or spec.loader is None:
        raise HTTPException(status_code=400, detail="invalid plugin")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not hasattr(module, "probe"):
        raise HTTPException(status_code=400, detail="probe function missing")
    return {"result": module.probe()}

