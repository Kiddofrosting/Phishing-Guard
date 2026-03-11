"""
extensions.py — All Flask extensions instantiated here.
Import from this module everywhere (routes, utils, engine).
Never import extensions from app.py to avoid circular imports
and NoneType errors on mongo.db.
"""
from flask_pymongo import PyMongo
from flask_jwt_extended import JWTManager
from flask_mail import Mail
from flask_bcrypt import Bcrypt
from flask_babel import Babel

mongo   = PyMongo()
jwt     = JWTManager()
mail    = Mail()
bcrypt  = Bcrypt()
babel   = Babel()
