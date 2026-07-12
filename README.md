# SBOM Risk Scorer

A comprehensive full-stack application for analyzing and scoring security risks in Software Bill of Materials (SBOM) files. This project combines machine learning-based risk prediction with interactive visualization and compliance tracking.

## Features

- **SBOM Upload & Analysis**: Upload SBOM files in multiple formats for automatic parsing and analysis
- **Risk Scoring Engine**: ML-powered risk assessment for dependencies using vulnerability data
- **Dependency Graph Visualization**: Interactive graph visualization of application dependencies
- **Vulnerability Database**: Integrated vulnerability tracking and impact analysis
- **Compliance Dashboard**: Monitor compliance status across multiple applications
- **Risk Prediction**: Predict potential security risks based on historical patterns
- **What-If Simulator**: Simulate dependency changes and their impact on risk scores
- **SBOM Comparison**: Compare multiple SBOMs to identify differences and changes
- **Authentication**: Secure user authentication with JWT tokens
- **Real-time Notifications**: Get alerts for critical vulnerabilities and risk changes

## Tech Stack

### Backend
- **Framework**: FastAPI (Python)
- **Task Queue**: Celery with Redis
- **Database**: Configured for integration
- **ML**: TensorFlow/scikit-learn for risk prediction
- **APIs**: Microsoft Graph API integration for enterprise features

### Frontend
- **Framework**: React with TypeScript
- **Build Tool**: Vite
- **Styling**: CSS
- **State Management**: React hooks

## Project Structure

```
sbom-risk-scorer/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   └── endpoints/          # API route handlers
│   │   ├── core/                   # Database & security config
│   │   ├── models/                 # Data models
│   │   ├── schemas/                # Request/response schemas
│   │   ├── services/               # Business logic
│   │   ├── tasks/                  # Celery tasks
│   │   └── main.py                 # FastAPI app entry point
│   ├── data/                       # Datasets & vulnerability DB
│   ├── tests/                      # Unit tests
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── pages/                  # React pages/components
│   │   ├── services/               # API client services
│   │   ├── assets/                 # Static assets
│   │   └── main.tsx                # React entry point
│   ├── Dockerfile
│   ├── package.json
│   ├── vite.config.ts
│   └── tsconfig.json
└── docker-compose.yml              # Multi-container orchestration
```

## Installation

### Prerequisites
- Python 3.9+
- Node.js 16+
- Docker & Docker Compose (optional)

### Backend Setup

```bash
cd backend
pip install -r requirements.txt
python app/main.py
```

The backend will start on `http://localhost:8000`

### Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

The frontend will start on `http://localhost:5173`

### Using Docker Compose

```bash
docker-compose up
```

This will start both backend and frontend services.

## API Endpoints

### Authentication
- `POST /api/auth/login` - User login
- `POST /api/auth/logout` - User logout

### SBOM Management
- `POST /api/sbom/upload` - Upload SBOM file
- `GET /api/sbom/{id}` - Get SBOM details
- `POST /api/sbom/compare` - Compare two SBOMs

### Risk Assessment
- `GET /api/risk/score/{app_id}` - Get risk score for application
- `POST /api/risk/predict` - Predict risk based on dependencies
- `GET /api/risk/what-if` - Simulate what-if scenarios

### Applications
- `GET /api/applications` - List all applications
- `GET /api/applications/{id}` - Get application details
- `POST /api/applications` - Create new application

### Reports
- `GET /api/reports` - List all reports
- `POST /api/reports/generate` - Generate compliance report

### Notifications
- `GET /api/notifications` - Get user notifications

### Graph
- `GET /api/graph/{app_id}` - Get dependency graph

## Configuration

Environment variables can be set in `.env` file:

```
DATABASE_URL=your_database_url
REDIS_URL=redis://localhost:6379
JWT_SECRET=your_jwt_secret
GRAPH_API_TOKEN=your_graph_api_token
```

## Testing

Run backend tests:

```bash
cd backend
pytest tests/
```

## Services Overview

### Risk Engines (`services/risk_engines.py`)
Calculates risk scores based on vulnerability data and dependency analysis.

### Prediction (`services/prediction.py`)
Machine learning module for predicting potential vulnerabilities.

### Parsers (`services/parsers.py`)
Handles parsing of various SBOM formats.

### Reports (`services/reports.py`)
Generates compliance and risk reports.

### Graph (`services/graph.py`)
Manages dependency graph construction and visualization.

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Support

For issues, questions, or suggestions, please open an issue on GitHub.

---

**Last Updated**: July 2026
