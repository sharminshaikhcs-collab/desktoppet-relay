import os
from datetime import datetime, timezone

import bcrypt
import certifi
from bson import ObjectId
from bson.errors import InvalidId
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError

load_dotenv()

app = FastAPI(title="DesktopPet Relay API")

MONGODB_URI = os.getenv("MONGODB_URI")
MONGODB_DB = os.getenv("MONGODB_DB", "desktoppet")

client = MongoClient(MONGODB_URI, tlsCAFile=certifi.where())
db = client[MONGODB_DB]


def oid(id_str):
    try:
        return ObjectId(id_str)
    except (InvalidId, TypeError):
        raise HTTPException(status_code=400, detail="Invalid id")


class SignupBody(BaseModel):
    username: str
    email: str
    password: str


class LoginBody(BaseModel):
    email: str
    password: str


class ResetPasswordBody(BaseModel):
    email: str
    new_password: str


@app.post("/users/signup")
def signup(body: SignupBody):
    try:
        hashed = bcrypt.hashpw(body.password.encode("utf-8"), bcrypt.gensalt())
        result = db.users.insert_one({
            "username": body.username,
            "email": body.email,
            "password": hashed.decode("utf-8"),
            "created_at": datetime.now(timezone.utc),
        })
        return {"ok": True, "user_id": str(result.inserted_id)}
    except DuplicateKeyError:
        return {"ok": False, "error": "An account with that email already exists."}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@app.post("/users/login")
def login(body: LoginBody):
    user = db.users.find_one({"email": body.email})
    if not user:
        return {"ok": False, "error": "No account found with that email."}

    if bcrypt.checkpw(body.password.encode("utf-8"), user["password"].encode("utf-8")):
        user["_id"] = str(user["_id"])
        user.pop("password", None)
        return {"ok": True, "user": user}
    return {"ok": False, "error": "Incorrect password."}


@app.post("/users/reset-password")
def reset_password(body: ResetPasswordBody):
    hashed = bcrypt.hashpw(body.new_password.encode("utf-8"), bcrypt.gensalt())
    result = db.users.update_one(
        {"email": body.email},
        {"$set": {"password": hashed.decode("utf-8")}},
    )
    if result.matched_count == 0:
        return {"ok": False, "error": "No account found with that email."}
    return {"ok": True}


class PetBody(BaseModel):
    user_id: str
    pet_name: str
    pet_type: str


class CustomizationBody(BaseModel):
    user_id: str
    pet_id: str
    appearance: str


@app.get("/pets/user/{user_id}")
def get_pet_for_user(user_id: str):
    pet = db.pets.find_one({"user_id": oid(user_id)})
    if pet:
        pet["_id"] = str(pet["_id"])
        pet["user_id"] = str(pet["user_id"])
        return {"ok": True, "pet": pet}
    return {"ok": True, "pet": None}


@app.post("/pets")
def save_pet(body: PetBody):
    try:
        result = db.pets.insert_one({
            "user_id": oid(body.user_id),
            "pet_name": body.pet_name,
            "type": body.pet_type,
            "created_at": datetime.now(timezone.utc),
        })
        return {"ok": True, "pet_id": str(result.inserted_id)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@app.post("/customizations")
def save_customization(body: CustomizationBody):
    try:
        db.customizations.insert_one({
            "user_id": oid(body.user_id),
            "pet_id": oid(body.pet_id),
            "appearance": body.appearance,
            "created_at": datetime.now(timezone.utc),
        })
        return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}


class ReminderBody(BaseModel):
    name: str
    text: str
    duration_seconds: int
    created_at: str


@app.post("/reminders")
def save_reminder(body: ReminderBody):
    db.reminders.replace_one(
        {"name": body.name},
        body.model_dump(),
        upsert=True,
    )
    return {"ok": True}


@app.get("/reminders")
def get_reminders():
    return {"ok": True, "reminders": list(db.reminders.find({}, {"_id": 0}))}


@app.delete("/reminders/{name}")
def delete_reminder(name: str):
    db.reminders.delete_one({"name": name})
    return {"ok": True}


class AlarmBody(BaseModel):
    name: str
    message: str
    duration_seconds: int
    created_at: str


@app.post("/alarms")
def save_alarm(body: AlarmBody):
    db.alarms.replace_one(
        {"name": body.name},
        body.model_dump(),
        upsert=True,
    )
    return {"ok": True}


@app.get("/alarms")
def get_alarms():
    return {"ok": True, "alarms": list(db.alarms.find({}, {"_id": 0}))}


@app.delete("/alarms/{name}")
def delete_alarm(name: str):
    db.alarms.delete_one({"name": name})
    return {"ok": True}


class TaskBody(BaseModel):
    user_id: str
    pet_id: str
    title: str
    description: str = ""
    due_date: str | None = None


@app.post("/tasks")
def save_task(body: TaskBody):
    try:
        db.tasks.insert_one({
            "user_id": oid(body.user_id),
            "pet_id": oid(body.pet_id),
            "title": body.title,
            "description": body.description,
            "status": "pending",
            "due_date": body.due_date,
            "created_at": datetime.now(timezone.utc),
        })
        return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}


@app.get("/")
def health():
    return {"status": "ok"}