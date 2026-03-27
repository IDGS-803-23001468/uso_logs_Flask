from flask import Blueprint, render_template
from flask_security import login_required, current_user
from flask_security.decorators import roles_required

from . import  db

main = Blueprint('main', __name__)

#DEfinimos la ruta principal
@main.route('/')
def index():
    return render_template('index.html')

#Definimos la ruta a la pagina del perfil
@main.route('/profile')
@login_required #AUTENTICACIÓN
#@roles_required('admin') #AUTORIZACIÓN
def profile():
    return render_template('perfil.html',
    name=current_user.name,
    email=current_user.email)