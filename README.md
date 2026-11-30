# julnow-gateway
JulNow API Gateway (Spring Cloud Gateway). Single entry for the mobile app and the admin web.

Port 8090. It routes `/api/...` to auth (8081), listing (8082) and booking (8083).
The routes are in `src/main/resources/application.yaml`. JWT check is added in T19.

## Run

Start the services you need first, then:

```powershell
.\gradlew.bat bootRun
```

Check: http://localhost:8090/actuator/health shows `UP`.

## Settings (all optional in dev)

| Variable | Default |
|---|---|
| `AUTH_SERVICE_URL` | `http://localhost:8081` |
| `LISTING_SERVICE_URL` | `http://localhost:8082` |
| `BOOKING_SERVICE_URL` | `http://localhost:8083` |
| `CORS_ORIGINS` | `http://localhost:5173` |
