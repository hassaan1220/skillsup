import 'dotenv/config';
import express from 'express';
import mysql from 'mysql2/promise';
import bcrypt from 'bcrypt';

const app = express();
const port = process.env.PORT || 3000;

const isLocal = ['localhost', '127.0.0.1'].includes(process.env.DB_HOST);

const database = mysql.createPool({
    host: process.env.DB_HOST,
    port: process.env.DB_PORT || 3306,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    ssl: isLocal ? undefined : { minVersion: 'TLSv1.2', rejectUnauthorized: true }
});

app.set('view engine', 'ejs');
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

app.get('/', (req, res) => res.render('index'));
app.get('/login', (req, res) => res.render('login'));
app.get('/signup', (req, res) => res.render('signup'));

app.post('/registration', async (req, res) => {
    const name = (req.body.name || '').trim();
    const email = (req.body.email || '').trim().toLowerCase();
    const { password = '', confirm = '' } = req.body;

    if (!name || !email || !password) return res.redirect('/signup?error=missing');
    if (password.length < 8) return res.redirect('/signup?error=short');
    if (password !== confirm) return res.redirect('/signup?error=mismatch');

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await database.execute(
            'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)',
            [name, email, hashedPassword]
        );
        res.redirect('/login');
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') return res.redirect('/signup?error=exists');
        console.error('Registration error:', err);
        res.redirect('/signup?error=server');
    }
});

app.listen(port, async () => {
    console.log(`Server is running on port ${port}`);
    try {
        await database.query('SELECT 1');
        console.log('Database is connected!');
    } catch (err) {
        console.error('Database is not connected:', err.message);
    }
});