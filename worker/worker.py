"""ARQ worker entry point. Run with: python worker/worker.py"""
import asyncio

from arq import run_worker

from src.queue.tasks import WorkerSettings

if __name__ == "__main__":
    run_worker(WorkerSettings)
