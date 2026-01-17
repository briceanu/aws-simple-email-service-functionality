from dotenv import load_dotenv
from aws_secrets import get_secret
from celery import Celery
from aws_logic import AwsService
import os
from dotenv import load_dotenv
from botocore.exceptions import ClientError

load_dotenv()


load_dotenv()
environment = os.getenv('environment')


if environment == 'production':
    # Load secrets from AWS
    secrets = get_secret()

    # loading the redis client
    REDIS_HOST = secrets['REDIS_HOST']
    REDIS_PORT = secrets['REDIS_PORT']
    redis_broker = secrets['redis_broker']
    redis_backend = secrets['redis_backend']

    redis_client = f'rediss://{REDIS_HOST}:{REDIS_PORT}/{redis_broker}'
    backend = f'rediss://{REDIS_HOST}:{REDIS_PORT}/{redis_backend}'

if environment == 'development':

    REDIS_HOST = os.getenv('REDIS_HOST')
    REDIS_PORT = os.getenv('REDIS_PORT')
    redis_broker = os.getenv('redis_broker')
    redis_backend = os.getenv('redis_backend')

    redis_client = f'redis://{REDIS_HOST}:{REDIS_PORT}/{redis_broker}'
    backend = f'redis://{REDIS_HOST}:{REDIS_PORT}/{redis_backend}'


celery = Celery("tasks", broker=redis_client, backend=backend)

aws_client = AwsService()


@celery.task(bind=True, max_retries=4)
def celery_send_email_task(self, to_email: str, subject: str, message: str):
    try:
        # instanciate the class and call the send_email function to send the email
        # arguments needed:
        # ----- to_email: str, subject: str, message: str ------ #
        aws_client.send_email(
            to_email=to_email, subject=subject, message=message)
        return 'Email sent successfully'

    except Exception as exc:
        raise self.retry(exc=exc, countdown=5)


@celery.task(bind=True, max_retries=5)
def upload_image_to_s3_task(self, body: bytes, content_type: str, key: str, bucket: str):
    try:
        aws_client.upload_file_to_s3(
            body=body, content_type=content_type, key=key, bucket=bucket)
        return "Images uploaded successfully"

    except ClientError as e:
        error_code = e.response["Error"]["Code"]

        if error_code == "MessageRejected":
            raise RuntimeError("SES rejected email permanently")

        # ✅ RETRY only transient errors
        raise self.retry(exc=e, countdown=5)


@celery.task(bind=True, max_retries=4)
def delete_image_s3_task(self, bucket, key):
    try:
        aws_client.remove_s3_image(bucket=bucket, key=key)
        return 'Image removed successfully.'
    except Exception as exc:
        raise self.retry(exc=exc, countdown=5)
