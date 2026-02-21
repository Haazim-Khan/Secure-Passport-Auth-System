import express from 'express';
import pg from 'pg';
import bcrypt from 'bcrypt';
import passport from 'passport';
import session from 'express-session';
import {Strategy as LocalStrategy} from 'passport-local';
import {Strategy as GoogleStrategy} from 'passport-google-oauth20';
import dotenv from 'dotenv';

const app = express();
dotenv.config();
const port = process.env.PORT;
const saltRounds = 10;
const oneHour = 60 * 60 * 1000;

app.set('view engine', 'ejs');
app.use(express.static('public'));
app.use(express.urlencoded({extended:true}));
app.use(session({
    secret:  process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        maxAge: oneHour
    }
}));
app.use(passport.initialize());
app.use(passport.session());

const db = new pg.Client({
  user: process.env.PG_USER,
  host: process.env.PG_HOST,
  database: process.env.PG_DATABASE,
  password: process.env.PG_PASSWORD,
  port: process.env.PG_PORT
});

db.connect();

// GET Request Route...
app.get('/', (req, res)=>{
    res.render('home');
});

app.get('/login', (req, res)=>{
    res.render('login');
});

app.get('/register', (req, res)=>{
    res.render('register');
});

app.get('/dashboard', (req, res)=>{
    if(req.isAuthenticated()) res.render('dashboard');
    else res.redirect('/login');
});

app.get('/google', passport.authenticate('google', {
    scope: ['profile', 'email']
}));

app.get('/auth/google/secrets', passport.authenticate('google', {
    successRedirect: '/dashboard',
    failureRedirect: '/login'
}));

app.get('/logout', (req, res)=>{
    req.logout((error)=>{
        if(error) return res.send('Error While Logout...');
        else res.redirect('/login');
    });
});

// POST Request Route...
app.post('/register', async (req, res)=>{
    const user_email = req.body.username;
    const user_password = req.body.password;
    try{
       const check_email = await db.query("SELECT * FROM users WHERE email = $1", [user_email]);
       if(check_email.rows.length > 0){
        return res.send('This Email Is Already Avaliable In DataBase... Please Try Different Email...');
       }
       else{
        bcrypt.hash(user_password, saltRounds, async (error, hash)=>{
            if(error) return res.send('Error While Hashing Password!');
            else{
                const inserted_data = await db.query("INSERT INTO users (email, password) VALUES ($1, $2) RETURNING *", [user_email, hash]);
                const user = inserted_data.rows[0].email;
                req.login(user, (error)=>{
                    if(error) return res.send('Error While Login!');
                    else res.redirect('/dashboard');
                });
            }
        });
       }
    }
    catch(error){
        res.send('Error While Fetching DataBase...');
    }
});

app.post('/login', passport.authenticate('local', {
    successRedirect: '/dashboard',
    failureRedirect: '/login'
}));

passport.use('local', new LocalStrategy(async (username, password, cb)=>{
    try{
        const check_user = await db.query("SELECT * FROM users WHERE email = $1 ", [username]);
        if(check_user.rows.length > 0){
            const hashed_password = check_user.rows[0].password;
            if(hashed_password === 'google') return cb(null, check_user.rows[0].email);
            bcrypt.compare(password, hashed_password, (error, valid)=>{
                if(error) return cb('Error While Comparing...');
                if(valid) return cb(null, check_user.rows[0].email);
                else return cb(null, false);
            });
        }
        else return cb('User Not Found!');
    }
    catch(error){
        cb('Error While Fetching DataBase...');
    }
}));

passport.use('google', new GoogleStrategy({
    clientID: process.env.CLIENT_ID,
    clientSecret: process.env.CLIENT_SECRET,
    callbackURL: process.env.CALL_BACK_URL,
    userProfileURL: process.env.USER_PROFILE_URL
}, async (accessToken, refreshToken, profile, cb)=>{
    try{
        const email = profile.emails[0].value;
        const check_user = await db.query("SELECT * FROM users WHERE email = $1 ", [email]);
        if(check_user.rows.length > 0){
            return cb(null, check_user.rows[0].email);
        }
        else{
            const insert = await db.query("INSERT INTO users (email, password) VALUES ($1, 'google') RETURNING *", [email]);
            return cb(null, insert.rows[0].email);
        }        
    }
    catch(error){
        cb('Error While Fetching DataBase...');
    }
}));

passport.serializeUser((user, cb)=>{
    cb(null, user);
});

passport.deserializeUser((user, cb)=>{
    cb(null, user);
});

app.listen(port, ()=>{
    console.log('Server Is Running....');
});