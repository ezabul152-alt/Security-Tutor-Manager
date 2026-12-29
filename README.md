# 🔐 Secure Tutor Manager

**Secure Tutor Manager** is a web-based student and tuition management application developed using Python and Flask. It helps private tutors manage student information, track monthly tuition fees, and monitor account security through a collection of security-focused features.

The project combines student management functionality with practical cybersecurity implementations, including password hashing, email-based two-factor authentication (2FA), AES encryption, CSRF protection, account lockout mechanisms, and security activity logging.

## ✨ Key Features

### 👤 1. User Authentication & Account Management
- User registration and login.
- Secure password storage using bcrypt hashing.
- Email-based OTP verification (Two-Factor Authentication).
- Forgot password and password reset functionality.
- Strong password policy enforcement.
- Automatic account lockout after repeated failed login attempts.

### 🎓 2. Student Management
- Add new students with personal and academic information.
- Store student name, class, subject, phone number, and monthly tuition fee.
- Search students by name, class, or subject.
- Update student fee payment status.
- Delete student records.
- Individual tutor data isolation.

### 💰 3. Tuition Fee Management
- Track monthly tuition fees.
- Mark fees as Paid or Unpaid.
- View total registered students.
- Monitor the number of students with unpaid fees.
- Calculate the total outstanding tuition amount.

### 🛡️ 4. Security Features

Security is one of the main focuses of this project.

| Security Feature | Implementation |
|---|---|
| Password Hashing | bcrypt |
| Data Encryption | AES-256-GCM |
| Two-Factor Authentication | Email OTP verification |
| CSRF Protection | Flask-WTF |
| Rate Limiting | Flask-Limiter |
| Account Lockout | Automatic lockout after failed attempts |
| Session Security | HttpOnly and SameSite cookies |
| Session Timeout | 5-minute idle timeout |
| Security Headers | CSP, X-Frame-Options, and other headers |
| SQL Injection Protection | Parameterized SQL queries |
| Password Reset | Time-limited, hashed reset tokens |
| Device Recognition | Known-device tracking |
| Security Monitoring | Audit logs and suspicious-input logging |

### 📧 5. Email Notifications
- Send six-digit OTP codes during login.
- Notify users about new-device logins.
- Send password recovery links.
- Apply expiration limits to verification codes and password reset tokens.

### 📊 6. Security Monitoring
- Maintain an audit log of security-related events.
- Track successful and failed login attempts.
- Monitor account lockouts.
- Record suspicious input activity.
- Display security statistics.
- Provide role-based access to security logs.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| MySQL | Relational database |
| HTML5 | Web page structure |
| CSS3 | Custom styling |
| Bootstrap 5 | Responsive user interface |
| Jinja2 | Server-side templating |
| JavaScript | Frontend interactions |
| bcrypt | Password hashing |
| Cryptography | AES-256-GCM encryption |
| Flask-WTF | CSRF protection |
| Flask-Limiter | Rate limiting |
| python-dotenv | Environment variable management |
| MySQL Connector | Database connectivity |
| SMTP | Email delivery |

## 📂 Project Structure

```text
Secure-Tutor-Manager/
│
├── app.py
├── app_backup.py
│
├── static/
│   ├── app.js
│   └── style.css
│
├── templates/
│   ├── add_student.html
│   ├── app_base.html
│   ├── base.html
│   ├── csrf_error.html
│   ├── dashboard.html
│   ├── forgot_password.html
│   ├── login.html
│   ├── rate_limited.html
│   ├── register.html
│   ├── reset_password.html
│   ├── security_log.html
│   └── verify_otp.html
│
├── .env
└── README.md
```

## ⚙️ Installation & Setup

### Prerequisites

Install the following before running the application:

- Python 3.10 or later
- MySQL Server
- MySQL Workbench (recommended)
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/Secure-Tutor-Manager.git
```

Navigate into the project directory:

```bash
cd Secure-Tutor-Manager
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate the environment.

**Windows:**

```bash
venv\Scripts\activate
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install Flask mysql-connector-python bcrypt cryptography python-dotenv Flask-Limiter Flask-WTF
```

### 4. Configure MySQL

Create a database named:

```sql
CREATE DATABASE secure_tutor;
```

The application expects the following tables:

- `users`
- `students`
- `otp_codes`
- `password_resets`
- `known_devices`
- `audit_logs`

**Important:** The uploaded project ZIP does not include a database schema SQL file. You must create or import the required table structures before running the application.

### 5. Configure Environment Variables

Create a `.env` file in the project root.

```env
SECRET_KEY=your_flask_secret_key
AES_KEY=your_64_character_hex_key

MAIL_USER=your_email@gmail.com
MAIL_APP_PASSWORD=your_gmail_app_password
```

Generate a suitable AES key using:

```python
import secrets

print(secrets.token_hex(32))
```

For Gmail SMTP authentication, configure a Google App Password.

The database connection settings are currently configured inside `get_db()` in `app.py`. Update them to match your local MySQL configuration.

### 6. Run the Application

Start the Flask application:

```bash
python app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

Register an account and explore the application.

## 🔒 Security Considerations

This project demonstrates several practical web application security concepts.

- Passwords are never stored as plaintext.
- Sensitive phone numbers are encrypted using AES-256-GCM.
- Login requires email OTP verification after password authentication.
- CSRF protection is enabled for POST requests.
- Rate limiting helps prevent repeated authentication attempts.
- Session cookies use HttpOnly and SameSite settings.
- Security events are recorded for monitoring.
- Parameterized SQL queries are used to reduce SQL injection risks.

**Deployment warning:** This project is intended as an educational and development application. Review database credentials, secret management, HTTPS, production server configuration, and security settings before deploying it publicly.

## 🚀 Future Improvements

Potential improvements include:

- Dedicated administrator dashboard.
- Student attendance management.
- Automated monthly fee reminders.
- PDF invoice generation.
- Student performance tracking.
- Advanced security analytics.
- Database backup and recovery.
- Deployment with production-grade configuration.

## 🎯 Project Objectives

1. Develop a secure platform for private tutor management.
2. Implement practical cybersecurity mechanisms in a real-world web application.
3. Protect sensitive user and student information.
4. Simplify student record and tuition fee management.
5. Demonstrate secure authentication, encryption, and database operations.

## 👨‍💻 Author

**Ezabul Alam**

Computer Science & Engineering Student  
Aspiring Cybersecurity Professional

- GitHub: [Your GitHub Profile](https://github.com/YOUR-USERNAME)

---

⭐ If you find this project interesting, consider giving the repository a star!

**Built with Python, Flask, MySQL, and a security-first approach.**
