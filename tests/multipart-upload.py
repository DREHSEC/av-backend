import argparse
import asyncio
import math
import os
import aiohttp
from pathlib import Path
from typing import List, Dict
from tqdm import tqdm

class MultipartUploader:
    def __init__(self, api_url: str, api_key: str):
        self.api_url = api_url.rstrip('/')
        self.headers = {
            "X-API-Key": api_key,
            "Content-Type": "application/octet-stream"
        }
        self.part_size = 5 * 1024 * 1024  # 5MB chunks
        self.max_concurrent_uploads = 4

    async def init_upload(self, filename: str, file_size: int) -> str:
        """Initialize multipart upload"""
        async with aiohttp.ClientSession() as session:
            async with session.post(
                f"{self.api_url}/upload/init",
                headers={"X-API-Key": self.headers["X-API-Key"]},
                json={
                    "filename": filename,
                    "file_size": file_size,
                    "content_type": "application/zip"
                }
            ) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise Exception(f"Failed to initialize upload: {text}")
                return await resp.text()

    async def get_upload_url(self, upload_id: str, part_number: int) -> str:
        """Get presigned URL for part upload"""
        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"{self.api_url}/upload/{upload_id}/part/{part_number}",
                headers={"X-API-Key": self.headers["X-API-Key"]}
            ) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise Exception(f"Failed to get upload URL: {text}")
                data = await resp.json()
                return data["url"]

    async def upload_part(
        self, 
        session: aiohttp.ClientSession,
        url_info: dict, 
        file_path: str,
        part_number: int,
        progress_bar: tqdm,
        retries: int = 3,
        backoff: float = 1.0
    ) -> Dict:
        """Upload a single part with retries"""
        offset = (part_number - 1) * self.part_size
        last_error = None
        
        for attempt in range(retries):
            try:
                with open(file_path, 'rb') as f:
                    f.seek(offset)
                    data = f.read(self.part_size)

                headers = {
                    "Content-Type": "application/octet-stream",
                }

                async with session.put(
                    url_info["url"],
                    data=data,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=300)
                ) as resp:
                    if resp.status != 200:
                        text = await resp.text()
                        raise Exception(f"Upload failed with status {resp.status}: {text}")

                    etag = resp.headers.get("ETag", "").strip('"')
                    if not etag:
                        raise Exception("No ETag received from server")

                    progress_bar.update(len(data))
                    return {"PartNumber": part_number, "ETag": etag}

            except Exception as e:
                last_error = e
                if attempt < retries - 1:
                    wait_time = backoff * (2 ** attempt)
                    print(f"\nRetrying part {part_number} in {wait_time:.1f}s after error: {e}")
                    await asyncio.sleep(wait_time)
                else:
                    raise Exception(f"Failed to upload part {part_number} after {retries} attempts: {e}") from last_error

    async def complete_upload(self, upload_id: str, parts: List[Dict]) -> Dict:
        """Complete the multipart upload and start scan"""
        async with aiohttp.ClientSession() as session:
            async with session.post(
                f"{self.api_url}/upload/{upload_id}/complete",
                headers={"X-API-Key": self.headers["X-API-Key"]},
                json=sorted(parts, key=lambda x: x["PartNumber"])
            ) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise Exception(f"Failed to complete upload: {text}")
                return await resp.json()

    async def upload_file(self, file_path: str):
        """Upload file and wait for scan results"""
        connector = aiohttp.TCPConnector(limit=5)  # Reduce concurrent connections
        timeout = aiohttp.ClientTimeout(total=3600)  # 1 hour total timeout
        
        try:
            file_size = os.path.getsize(file_path)
            filename = os.path.basename(file_path)
            total_parts = math.ceil(file_size / self.part_size)

            print(f"Initializing upload for {filename} ({file_size/1024/1024:.2f} MB)")
            upload_id = await self.init_upload(filename, file_size)

            parts = []
            async with aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                trust_env=True
            ) as session:
                with tqdm(total=file_size, unit='B', unit_scale=True, desc="Uploading") as progress_bar:
                    # Reduce batch size to 2 for more stability
                    batch_size = 2
                    for i in range(0, total_parts, batch_size):
                        batch_tasks = []
                        for part_number in range(i + 1, min(i + batch_size + 1, total_parts + 1)):
                            url_info = await self.get_upload_url(upload_id, part_number)
                            task = asyncio.create_task(
                                self.upload_part(
                                    session, 
                                    url_info, 
                                    file_path, 
                                    part_number, 
                                    progress_bar
                                )
                            )
                            batch_tasks.append(task)

                        # Wait for batch to complete
                        batch_results = await asyncio.gather(*batch_tasks, return_exceptions=True)
                        for result in batch_results:
                            if isinstance(result, Exception):
                                raise result
                            parts.append(result)

            print("\nUpload complete, finalizing...")
            result = await self.complete_upload(upload_id, parts)
            return result

        except Exception as e:
            print(f"\nError: {e}")
            raise

async def main():
    parser = argparse.ArgumentParser(description='Upload and scan large files')
    parser.add_argument('file', help='File to upload')
    parser.add_argument('--api-url', default='http://localhost:8000', help='API URL')
    parser.add_argument('--api-key', default=os.getenv('API_KEY'), help='API Key')
    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"Error: File {args.file} does not exist")
        return

    uploader = MultipartUploader(args.api_url, args.api_key)
    try:
        result = await uploader.upload_file(args.file)
        print("\nScan Results:")
        print(f"Status: {result['status']}")
        print(f"Total files: {result.get('total_files', 0)}")
        print(f"Infected files: {result.get('infected_files', 0)}")
        for file_result in result.get('results', []):
            status = "INFECTED" if file_result['is_malicious'] else "CLEAN"
            threat = f" ({file_result['threat_name']})" if file_result['threat_name'] else ""
            print(f"{file_result['filename']}: {status}{threat}")
    except Exception as e:
        print(f"\nError: {e}")

if __name__ == "__main__":
    asyncio.run(main())
