# 🔐 Secure Authentication System (Node.js + Passport + PostgreSQL)

A complete authentication system built using **Node.js**, **Express**, **Passport.js**, and **PostgreSQL** supporting:

- Local Authentication (Email + Password)
- Google OAuth Login
- Session-based Authentication
- Secure Password Hashing
- Persistent Login Sessions

---

## 🚀 Features

✔ User Registration  
✔ User Login  
✔ Google Sign-In  
✔ Session Authentication  
✔ Logout System  
✔ Protected Routes  
✔ Password Hashing (bcrypt)  
✔ Environment Variable Security  

---

## 🧠 Authentication Flow

### Local Login
1. User enters email + password  
2. Server verifies credentials  
3. Session created  
4. Cookie stored in browser  

### Google Login
1. User clicks Google Login  
2. Redirected to Google  
3. Google authenticates user  
4. Google sends profile back  
5. Server creates session  

---

## 🛠 Tech Stack

- Node.js
- Express.js
- PostgreSQL
- Passport.js
- bcrypt
- express-session
- EJS
- dotenv
