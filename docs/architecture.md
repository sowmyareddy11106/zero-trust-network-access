
# System Architecture

## 1. Project Overview

The Zero Trust Network Access Monitoring System is a security-focused application designed to evaluate user authentication, device security, and access risk before granting access to protected resources.

The system follows the Zero Trust principle: Never Trust, Always Verify.

## 2. Architecture Components

The application consists of the following components:

### A. User Interface
- HTML, CSS, and JavaScript dashboard.
- Displays security statistics and recent security events.
- Automatically refreshes dashboard information every 10 seconds.

### B. API Layer
- Developed using FastAPI.
- Receives user requests through REST API endpoints.
- Validates incoming data using Pydantic models.

### C. Authentication Module
- Verifies user credentials using environment variables.
- Returns successful or failed authentication results.

### D. Device Verification Module
- Checks antivirus status.
- Checks disk encryption.
- Checks screen lock configuration.
- Determines whether a device is trusted or untrusted.

### E. Risk Assessment Module
- Evaluates device trust.
- Considers failed login attempts.
- Checks suspicious activity.
- Considers unusual login locations.
- Calculates a risk score and risk level.

### F. Authorization Module
- Evaluates authentication status, device trust, and risk score.
- Determines whether access should be granted or denied.

### G. Audit Logging Module
- Records security events.
- Stores event details and their status.
- Provides information for dashboard monitoring.

### H. Dashboard Module
- Collects security statistics.
- Displays login attempts, device verification results, risk levels, and access decisions.
- Displays recent security events.

## 3. System Workflow

The system provides four independent security API operations:

1. **User Authentication (`POST /login`)**
   - Verifies the username and password.
   - Returns an authentication success or failure result.

2. **Device Verification (`POST /verify-device`)**
   - Checks antivirus status, disk encryption, and screen lock.
   - Determines whether the device is trusted or untrusted.

3. **Risk Assessment (`POST /assess-risk`)**
   - Evaluates device trust, failed login attempts, suspicious activity, and unusual location.
   - Calculates a risk score and risk level.

4. **Access Authorization (`POST /authorize`)**
   - Evaluates the authentication status, device trust, and risk score supplied in the request.
   - Determines whether access should be granted or denied.

Each API operation records its security event through the audit logging module.

The dashboard retrieves security statistics and recent events through its API endpoints and displays the information in the web interface.

## 4. Technologies Used

- Python
- FastAPI
- Pydantic
- Uvicorn
- HTML
- CSS
- JavaScript
- JSON
- Pytest

## 5. Design Principle

The system demonstrates a simplified Zero Trust security approach in which authentication alone is not sufficient to grant access. Device security and risk assessment are also considered before authorization.

## 6. System Architecture Diagram

![Zero Trust System Architecture](architecture 1.png)