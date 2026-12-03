# API Documentation

## Base URL

`http://127.0.0.1:8000`

## 1. Home Endpoint

- **Method:** GET
- **Endpoint:** `/`
- **Purpose:** Checks whether the application is running.
- **Response:** Returns a welcome message.

## 2. User Authentication

- **Method:** POST
- **Endpoint:** `/login`
- **Purpose:** Verifies user credentials using environment-based configuration.
- **Input:**
  - `username` (string)
  - `password` (string)
- **Response:** Returns authentication success or failure.

## 3. Device Verification

- **Method:** POST
- **Endpoint:** `/verify-device`
- **Purpose:** Evaluates the security status of a device.
- **Input:**
  - `device_id` (string)
  - `antivirus_enabled` (boolean)
  - `disk_encrypted` (boolean)
  - `screen_lock_enabled` (boolean)
- **Response:** Returns device trust status and security issues.

## 4. Risk Assessment

- **Method:** POST
- **Endpoint:** `/assess-risk`
- **Purpose:** Calculates the security risk score and risk level.
- **Input:**
  - `device_trusted` (boolean)
  - `failed_attempts` (integer)
  - `suspicious_activity` (boolean)
  - `unusual_location` (boolean)
- **Response:** Returns risk score, risk level, and risk factors.

## 5. Access Authorization

- **Method:** POST
- **Endpoint:** `/authorize`
- **Purpose:** Evaluates whether access should be granted or denied.
- **Input:**
  - `authenticated` (boolean)
  - `device_trusted` (boolean)
  - `risk_score` (number)
- **Response:** Returns the access authorization decision.

## 6. Security Dashboard Data

- **Method:** GET
- **Endpoint:** `/dashboard`
- **Purpose:** Retrieves security statistics for the dashboard.
- **Response:** Returns dashboard metrics.

## 7. Dashboard User Interface

- **Method:** GET
- **Endpoint:** `/dashboard-ui`
- **Purpose:** Serves the web-based monitoring dashboard.
- **Response:** Returns the HTML dashboard page.

## 8. Recent Security Events

- **Method:** GET
- **Endpoint:** `/recent-events`
- **Purpose:** Retrieves recent security events.
- **Response:** Returns a list of recorded security events.

## API Workflow

The authentication, device verification, risk assessment, and authorization endpoints are independent API operations.

The `/authorize` endpoint evaluates the authentication status, device trust status, and risk score provided in its request.

Each security operation records an event through the audit logging module.

The dashboard retrieves security statistics and recent events using its respective API endpoints.

## API Testing

Automated API tests are implemented using Pytest and FastAPI TestClient.

Run the following command to execute the tests:

```bash
pytest -v
```

All eight API endpoints are covered in the project documentation.