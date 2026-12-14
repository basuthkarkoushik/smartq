# SmartQ – Queue Management System

A full-stack queue management application built with **Node.js**, **PostgreSQL**, and a vanilla **HTML/CSS/JavaScript** frontend.

## Tech Stack

- **Backend:** Node.js, PostgreSQL
- **Frontend:** HTML, CSS, JavaScript
- **Database:** PostgreSQL (with local SQLite file for development)

## Features

- Customer booking and queue entry
- Admin dashboard for queue monitoring
- Staff management and assignment
- Queue status tracking
- History and analytics

## Project Structure

```
smartq/
├── backend/
│   ├── package.json    (Node.js + pg dependency)
│   ├── server.js       (API server)
│   └── smartq.db       (SQLite dev database)
├── frontend/
│   ├── index.html      (Home/landing)
│   ├── booking.html    (Queue booking)
│   ├── dashboard.html  (Admin dashboard)
│   ├── admin.html      (Admin panel)
│   ├── staff.html      (Staff management)
│   ├── queue.html      (Queue view)
│   ├── history.html    (History)
│   ├── profile.html    (User profile)
│   ├── app.js          (Main JS)
│   ├── fx.js           (Effects)
│   ├── theme.js        (Theme handling)
│   └── style.css, theme.css, fx.css
└── node_modules/
```

## Getting Started

1. Navigate to the backend folder and install dependencies:
   ```bash
   cd backend
   npm install
   ```
2. Start the server:
   ```bash
   node server.js
   ```
3. Open the frontend HTML files in a browser.

## Author

**Basudha Karkoushik** – [GitHub](https://github.com/basuthkarkoushik)
