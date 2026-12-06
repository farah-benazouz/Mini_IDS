from flask import Flask


def create_app():
    app = Flask(__name__, template_folder="../templates")

    from app.routes import main
    app.register_blueprint(main)

    return app

#Flask(__name__) initialise notre application Flask.
#create_app() est une fonction qui construit l'application.
#register_blueprint(main) connecte les routes à notre application.