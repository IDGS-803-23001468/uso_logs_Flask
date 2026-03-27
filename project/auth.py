from flask import Blueprint, render_template, redirect, url_for, request, flash
from werkzeug.security import generate_password_hash, check_password_hash

from flask_security import login_required, login_user, logout_user

import logging
from flask_security import current_user

from .models import User
from . import db, user_datastore

auth = Blueprint('auth', __name__, url_prefix='/security')


@auth.route('/login')
def login():
    return render_template('security/login.html')


@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False

    # Buscar usuario
    user = User.query.filter_by(email=email).first()

    if not user:
        logging.warning(f"Login fallido - usuario no existe: {email}")
        flash('El correo o la contraseña son incorrectos')
        return redirect(url_for('auth.login'))

    if not check_password_hash(user.password, password):
        logging.warning(f"Login fallido - contraseña incorrecta: {email}")
        flash('El correo o la contraseña son incorrectos')
        return redirect(url_for('auth.login'))

    # Login
    login_user(user, remember=remember)

    logging.info(f"Usuario logueado exitosamente: {user.email}")

    return redirect(url_for('main.profile'))


@auth.route('/register')
def register():
    return render_template('security/register.html')


@auth.route('/register', methods=['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')

    try:
        # VALIDACIÓN
        if not email or not name or not password:
            logging.warning("Registro fallido - campos vacíos")
            flash("Todos los campos son obligatorios")
            return redirect(url_for('auth.register'))

        user = User.query.filter_by(email=email).first()

        if user:
            logging.warning(f"Registro fallido - usuario ya existe: {email}")
            flash('Ese correo electrónico ya existe')
            return redirect(url_for('auth.register'))

        user_datastore.create_user(
            name=name,
            email=email,
            password=generate_password_hash(password, method='pbkdf2:sha256')
        )

        db.session.commit()

        logging.info(f"Nuevo usuario registrado: {email}")
        flash("Usuario registrado correctamente")

        return redirect(url_for('auth.login'))

    except Exception as e:
        logging.error(f"Error en registro: {str(e)}")
        flash("Error en el sistema")
        return redirect(url_for('auth.register'))


@auth.route('/logout')
@login_required #AUTENTICACIÓN
def logout():
    email = current_user.email
    logout_user()
    logging.info(f"Usuario cerró sesión: {email}")
    return redirect(url_for('main.index'))