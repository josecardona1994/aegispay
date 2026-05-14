"""
AegisPay - Database Models
"""
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    balance_aud = db.Column(db.Float, default=10000.00)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    # Flask-Login interface
    def is_authenticated(self): return True
    def is_active(self): return True
    def is_anonymous(self): return False
    def get_id(self): return str(self.id)


class Transaction(db.Model):
    __tablename__ = 'transactions'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    recipient_account = db.Column(db.String(80), nullable=False)
    recipient_name = db.Column(db.String(120))
    amount_aud = db.Column(db.Float, nullable=False)
    description = db.Column(db.String(200))
    status = db.Column(db.String(20), default='completed')  # completed, blocked, pending
    trust_score_at_tx = db.Column(db.Integer, default=100)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


class SecurityAlert(db.Model):
    __tablename__ = 'security_alerts'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    severity = db.Column(db.String(20), nullable=False)  # info, warning, critical
    signal_type = db.Column(db.String(50), nullable=False)  # arp, dns, tls, network
    title = db.Column(db.String(120), nullable=False)
    detail = db.Column(db.Text)
    trust_score = db.Column(db.Integer)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


def seed_demo_data():
    """Seed database with one demo user + a couple of past transactions."""
    if User.query.first() is not None:
        return  # already seeded

    demo = User(
        username='maria.santos',
        full_name='Maria Santos',
        balance_aud=14250.75
    )
    demo.set_password('Demo2026!')
    db.session.add(demo)
    db.session.commit()

    # Seed transactions for visual richness in dashboard
    seed_txs = [
        Transaction(sender_id=demo.id, recipient_account='BSB 062-000 Acct 12345678',
                    recipient_name='Origin Energy', amount_aud=187.40,
                    description='Electricity bill', trust_score_at_tx=100),
        Transaction(sender_id=demo.id, recipient_account='BSB 083-004 Acct 99887766',
                    recipient_name='Coles Online', amount_aud=92.15,
                    description='Groceries', trust_score_at_tx=98),
        Transaction(sender_id=demo.id, recipient_account='PayID alex@email.com',
                    recipient_name='Alex Chen', amount_aud=350.00,
                    description='Rent share', trust_score_at_tx=100),
    ]
    for tx in seed_txs:
        db.session.add(tx)
    db.session.commit()
