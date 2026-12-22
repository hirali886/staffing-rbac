import pytest
from app import create_app, db


@pytest.fixture()
def app():
    application = create_app()
    application.config.update(TESTING=True)

    with application.app_context():
        db.create_all()
        yield application
        db.session.rollback()


@pytest.fixture()
def client(app):
    return app.test_client()
