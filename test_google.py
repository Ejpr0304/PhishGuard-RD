import httpx
import asyncio

async def test():
    async with httpx.AsyncClient() as client:
        print("Testing Request")
        response = await client.get("https://www.googleapis.com/oauth2/v3/userinfo", headers={"Authorization": "Bearer BAD_TOKEN"})
        print(response.status_code)
        print(response.text)

asyncio.run(test())
