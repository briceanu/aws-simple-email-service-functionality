🚀 FastAPI User Management & Messaging Service

A cloud-native backend service built with FastAPI, designed for secure user authentication, media storage, transactional messaging, and robust logging.
The application integrates with AWS services to ensure scalability, security, and reliability.

✨ Features
🔐 Authentication & Security

JWT-based Access Tokens and Refresh Tokens

Multi-Factor Authentication (MFA) support

Backup codes for MFA recovery

Token blacklisting for secure logout and session invalidation

Role- and scope-based authorization

👤 User Management

User registration and authentication

Profile image upload and removal

Secure user data handling

🖼️ Media Storage

Upload and manage user profile images using Amazon S3

Asynchronous image processing via Celery tasks

Safe deletion of old images when updating profiles

📧 Email Services

Transactional email delivery using Amazon SES

Automatic welcome emails sent to newly registered users

Extensible email templates

📊 Logging

Structured logging of user actions and API requests

Logs integration for monitoring and debugging

Custom loggers for Celery tasks, database actions, and AWS interactions

☁️ AWS Integration

AWS Secrets Manager for secure configuration and credentials

Amazon S3 for image storage

Amazon SES for email delivery

🏗️ Architecture Overview

FastAPI – High-performance async web framework

SQLAlchemy (Async) – Database ORM

JWT – Secure token-based authentication

Celery + Redis – Background task processing and token blacklisting

AWS Services – Secrets, storage, and email

Logging – Centralized and structured logging for monitoring and debugging

🔄 Authentication Flow

User signs up → welcome email sent via SES

User signs in → access & refresh tokens issued

MFA challenge (if enabled)

Tokens validated per request

Logout → tokens blacklisted

Backup codes allow account recovery if MFA device is lost


📦 Installation

git clone https://github.com/briceanu/aws-simple-email-service-functionality.git
cd your-repo

python -m venv venv
source venv/bin/activate
pip install -r requirements.txt


▶️ Running the Application

uvicorn app.main:app --reload



