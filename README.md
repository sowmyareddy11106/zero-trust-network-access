# Zero Trust Network Access Monitoring System

A Python-based Zero Trust Security project that demonstrates authentication, device verification, risk assessment, access authorization, and security event monitoring through a web dashboard.

## Features

- User authentication using environment-based credentials
- Device trust verification
- Risk assessment based on security conditions
- Access authorization
- Security event logging
- Dashboard displaying security statistics
- Recent security event monitoring
- Automatic dashboard refresh

## Technologies Used

- Python
- FastAPI
- Uvicorn
- Pydantic
- HTML
- CSS
- JavaScript
- JSON
- Pytest

## Project Structure

```text
ZeroTrust_Project/
│
├── app/
│   ├── main.py
│   ├── database.py
│   ├── services/
│   │   ├── auth.py
│   │   ├── device.py
│   │   ├── risk.py
│   │   ├── authorization.py
│   │   ├── audit.py
│   │   └── dashboard.py
│   │
│   └── static/
│       └── dashboard.html
│
├── docs/
│   ├── architecture.md
│   └── api-documentation.md
│
├── tests/
│   └── test_main.py
│
├── .gitignore
├── requirements.txt
└── README.md
```

## Installation and Setup

1. Clone the repository:

```bash
git clone https://github.com/sowmyareddy11106/zero-trust-network-access.git
```

2. Navigate to the project directory:

```bash
cd zero-trust-network-access
```

3. Create a virtual environment:

```bash
python -m venv venv
```

4. Activate the environment on Windows:

```bash
venv\Scripts\activate
```

5. Install dependencies:

```bash
pip install -r requirements.txt
```

6. Create a `.env` file in the project root:

```env
ADMIN_USERNAME=admin
ADMIN_PASSWORD=your_password
```

Use your own local demo credentials. Never commit the `.env` file.

7. Start the application:

```bash
python -m uvicorn app.main:app --reload
```

## API Documentation

Once the application is running, visit:

`http://127.0.0.1:8000/docs`

### Available API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Home endpoint |
| POST | `/login` | User authentication |
| POST | `/verify-device` | Device security verification |
| POST | `/assess-risk` | Risk assessment |
| POST | `/authorize` | Access authorization |
| GET | `/dashboard` | Dashboard statistics |
| GET | `/recent-events` | Recent security events |
| GET | `/dashboard-ui` | Dashboard web interface |

## Dashboard

Visit:

`http://127.0.0.1:8000/dashboard-ui`

## Project Objective

The objective is to demonstrate the principles of Zero Trust Security, where access decisions are based on authentication, device verification, risk evaluation, and authorization rather than automatically trusting a user or device.

## Disclaimer

This is an educational demonstration project and is not intended for production security deployment.

## Running Automated Tests

The project includes automated API tests using Pytest.

To run the tests, execute:

```bash
pytest -v
```

The tests cover:
- Home endpoint
- Dashboard page and statistics
- Successful and failed login
- Trusted and untrusted device verification
- High and low risk assessment
- Access granted and denied
- Recent security events