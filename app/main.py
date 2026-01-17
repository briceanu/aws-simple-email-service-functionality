from fastapi import FastAPI
from app.routes.routes import router as user_router

from fastapi.middleware.cors import CORSMiddleware
import os
from dotenv import load_dotenv
load_dotenv()


environment = os.getenv('environment')


app = FastAPI(
    version="0.1.0",
    description=(
        "Backend service for user management and messaging. "
        "The application securely retrieves configuration and credentials "
        "from AWS Secrets Manager, stores and serves user images via Amazon S3, "
        "and sends transactional emails using Amazon SES. "
        "Designed for secure, scalable, and cloud-native deployments."
    ),
    # Disable API docs in production
    openapi_url=None if environment == "production" else "/openapi.json",
    docs_url=None if environment == "production" else "/docs",
    redoc_url=None if environment == "production" else "/redoc",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


app.include_router(user_router)
