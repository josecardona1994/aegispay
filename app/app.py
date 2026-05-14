"""
AegisPay - Main Flask Application
Mobile-first Progressive Web App for secure FinTech operations.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flask import (Flask, render_template, request, redirect, url_for,
                   flash, jsonify, session, abort)
from flask_login import (LoginManager, login_user, logout_user,
                         login_required, current_user)
from datetime import datetime

from config import Config
from models import db, User, Transaction, SecurityAlert, seed_demo_data
from detection_engine import (assess_trust, can_authorize_transaction,
                              can_authorize_login)
from threat_signals import start_passive_arp_sniffer


def create_app():
    app = Flask(__name__,
                template_folder='../templates',
                static_folder='../static')
    app.config.from_object(Config)

    db.init_app(app)
    login_manager = LoginManager()
    login_manager.init_app(app)
    login_manager.login_view = 'login'

    @login_manager.user_loader
    def load_user(uid):
        return User.query.get(int(uid))

    # Initialize DB on first run
    with app.app_context():
        db.create_all()
        seed_demo_data()

    # Start passive ARP sniffer (requires Npcap on Windows; degrades gracefully)
    start_passive_arp_sniffer()

    # -----------------------------------------------------------------
    # Public routes
    # -----------------------------------------------------------------
    @app.route('/')
    def index():
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))
        return redirect(url_for('login'))

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')

            # PROTECTION GATE 1: network must be safe enough to even attempt login
            allowed, reason, assessment = can_authorize_login()
            if not allowed:
                _log_alert(None, 'critical', 'login_blocked',
                           'Login blocked due to hostile network',
                           reason, assessment.score)
                return render_template('blocked.html',
                                       reason=reason,
                                       assessment=assessment.to_dict(),
                                       protected=Config.is_protected())

            user = User.query.filter_by(username=username).first()
            if user and user.check_password(password):
                login_user(user)
                return redirect(url_for('dashboard'))

            flash('Invalid credentials', 'error')

        return render_template('login.html', protected=Config.is_protected())

    @app.route('/logout')
    @login_required
    def logout():
        logout_user()
        return redirect(url_for('login'))

    # -----------------------------------------------------------------
    # Authenticated routes
    # -----------------------------------------------------------------
    @app.route('/dashboard')
    @login_required
    def dashboard():
        txs = (Transaction.query
               .filter_by(sender_id=current_user.id)
               .order_by(Transaction.timestamp.desc())
               .limit(8).all())
        return render_template('dashboard.html',
                               user=current_user,
                               transactions=txs,
                               protected=Config.is_protected())

    @app.route('/transfer', methods=['GET', 'POST'])
    @login_required
    def transfer():
        if request.method == 'POST':
            try:
                amount = float(request.form.get('amount', 0))
            except ValueError:
                amount = 0

            recipient = request.form.get('recipient', '').strip()
            description = request.form.get('description', '').strip()

            if amount <= 0 or not recipient:
                flash('Invalid transfer details', 'error')
                return redirect(url_for('transfer'))

            if amount > current_user.balance_aud:
                flash('Insufficient funds', 'error')
                return redirect(url_for('transfer'))

            # PROTECTION GATE 2: assess trust before authorizing money movement
            allowed, reason, assessment = can_authorize_transaction(amount)

            if not allowed:
                _log_alert(current_user.id, 'critical', 'tx_blocked',
                           f'Transfer of ${amount:.2f} blocked',
                           reason, assessment.score)
                # Persist a blocked transaction record for audit
                tx = Transaction(sender_id=current_user.id,
                                 recipient_account=recipient,
                                 recipient_name=request.form.get('recipient_name', ''),
                                 amount_aud=amount,
                                 description=description,
                                 status='blocked',
                                 trust_score_at_tx=assessment.score)
                db.session.add(tx)
                db.session.commit()

                return render_template('blocked.html',
                                       reason=reason,
                                       assessment=assessment.to_dict(),
                                       protected=Config.is_protected(),
                                       attempted_amount=amount)

            # Authorized - execute
            current_user.balance_aud -= amount
            tx = Transaction(sender_id=current_user.id,
                             recipient_account=recipient,
                             recipient_name=request.form.get('recipient_name', ''),
                             amount_aud=amount,
                             description=description,
                             status='completed',
                             trust_score_at_tx=assessment.score)
            db.session.add(tx)
            db.session.commit()

            flash(f'Transfer of ${amount:.2f} completed', 'success')
            return redirect(url_for('dashboard'))

        return render_template('transfer.html',
                               user=current_user,
                               protected=Config.is_protected())

    @app.route('/alerts')
    @login_required
    def alerts():
        items = (SecurityAlert.query
                 .filter_by(user_id=current_user.id)
                 .order_by(SecurityAlert.timestamp.desc())
                 .limit(20).all())
        return render_template('alerts.html',
                               alerts=items,
                               protected=Config.is_protected())

    # -----------------------------------------------------------------
    # API endpoints (consumed by frontend JS)
    # -----------------------------------------------------------------
    @app.route('/api/trust')
    def api_trust():
        """Live Trust Score endpoint, polled by frontend every 5s."""
        assessment = assess_trust()
        payload = assessment.to_dict()
        payload['protection_mode'] = Config.PROTECTION_MODE
        return jsonify(payload)

    @app.route('/api/health')
    def api_health():
        return jsonify({"status": "ok",
                        "mode": Config.PROTECTION_MODE,
                        "version": "2.0" if Config.is_protected() else "1.0"})

    @app.route('/api/reset-baseline', methods=['POST'])
    def api_reset_baseline():
        """Delete the stored ARP baseline so it is re-captured on next poll.
        Call this BEFORE launching the attack to ensure a clean baseline."""
        import json, os
        baseline_path = 'aegispay_baseline.json'
        try:
            if os.path.exists(baseline_path):
                os.remove(baseline_path)
            return jsonify({"status": "ok", "message": "Baseline cleared. Reload the app to re-capture."})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    # -----------------------------------------------------------------
    # PWA bits
    # -----------------------------------------------------------------
    @app.route('/manifest.json')
    def manifest():
        return app.send_static_file('manifest.json')

    @app.route('/service-worker.js')
    def service_worker():
        response = app.make_response(app.send_static_file('service-worker.js'))
        response.headers['Content-Type'] = 'application/javascript'
        response.headers['Service-Worker-Allowed'] = '/'
        return response

    # -----------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------
    def _log_alert(user_id, severity, signal_type, title, detail, score):
        alert = SecurityAlert(user_id=user_id,
                              severity=severity,
                              signal_type=signal_type,
                              title=title,
                              detail=detail,
                              trust_score=score)
        db.session.add(alert)
        db.session.commit()

    @app.context_processor
    def inject_globals():
        return {
            'protection_mode': Config.PROTECTION_MODE,
            'app_version': '2.0' if Config.is_protected() else '1.0',
            'now': datetime.utcnow,
        }

    return app


if __name__ == '__main__':
    app = create_app()
    print()
    print('=' * 60)
    print(f'  AegisPay v{"2.0 (PROTECTED)" if Config.is_protected() else "1.0 (VULNERABLE)"}')
    print(f'  Protection Mode: {Config.PROTECTION_MODE.upper()}')
    print(f'  Listening on http://0.0.0.0:5000')
    print(f'  Demo user: maria.santos / Demo2026!')
    print('=' * 60)
    print()
    app.run(host='0.0.0.0', port=5000, debug=False)
