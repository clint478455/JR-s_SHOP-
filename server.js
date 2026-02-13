const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());

// MongoDB connection
mongoose.connect(process.env.MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('Connected to MongoDB'))
.catch(err => console.error('MongoDB connection error:', err));

// User Schema
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, default: 'user' },
  phone: { type: String, required: false },
  // Profile fields
  fullName: { type: String, default: '' },
  dateOfBirth: { type: String, default: '' },
  phonePreference: { type: String, default: '' },
});

const User = mongoose.model('User', userSchema);

// Product Schema
const productSchema = new mongoose.Schema({
  name: { type: String, required: true },
  description: { type: String, required: true },
  price: { type: Number, required: true },
  image: { type: String, required: true },
}, { timestamps: true });

const Product = mongoose.model('Product', productSchema);

// Special Offer Schema
const specialOfferSchema = new mongoose.Schema({
  name: { type: String, required: true },
  description: { type: String, required: true },
  price: { type: Number, required: true },
  originalPrice: { type: Number },
  discount: { type: String },
  image: { type: String, required: true },
}, { timestamps: true });

const SpecialOffer = mongoose.model('SpecialOffer', specialOfferSchema);

// Site Settings Schema
const settingsSchema = new mongoose.Schema({
  primaryColor: { type: String, default: '#FFD700' },
  secondaryColor: { type: String, default: '#000000' },
  accentColor: { type: String, default: '#00f2fe' },
  headerGradientStart: { type: String, default: '#1e3c72' },
  headerGradientEnd: { type: String, default: '#2a5298' },
  siteName: { type: String, default: "JR's SHOP" },
  tagline: { type: String, default: 'Produits Apple Premium' },
}, { timestamps: true });

const Settings = mongoose.model('Settings', settingsSchema);

// Middleware to verify JWT
const verifyToken = (req, res, next) => {
  const token = req.header('Authorization');
  if (!token) return res.status(401).json({ message: 'Access denied' });

  try {
    const verified = jwt.verify(token, process.env.JWT_SECRET);
    req.user = verified;
    next();
  } catch (err) {
    res.status(400).json({ message: 'Invalid token' });
  }
};

// Routes

// Auth routes
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (!user) return res.status(400).json({ message: 'User not found' });

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) return res.status(400).json({ message: ' Invalid password' });

    const token = jwt.sign({ _id: user._id }, process.env.JWT_SECRET);
    
    // Personalized welcome messages for admins
    let welcomeMessage = null;
    if (user.role === 'admin') {
      const adminPhone = user.phone;
      if (adminPhone === '+243846422945') {
        welcomeMessage = 'Bienvenue Clint ! Ravi de vous revoir. Bonne gestion de votre boutique !';
      } else if (adminPhone === '+243833572099') {
        welcomeMessage = 'Bienvenue Emma ! Ravi de vous revoir. Bonne gestion de votre boutique !';
      } else {
        welcomeMessage = 'Bienvenue administrateur ! Ravi de vous revoir.';
      }
    }
    
    res.json({ 
      token, 
      user: { 
        _id: user._id, 
        username: user.username, 
        role: user.role 
      },
      welcomeMessage
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password, isAdmin, phone } = req.body;

    // Check if user already exists
    const existingUser = await User.findOne({ username });
    if (existingUser) return res.status(400).json({ message: 'Username already exists' });

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    let role = 'user';
    let phoneNumber = null;

    if (isAdmin) {
      // Check admin count
      const adminCount = await User.countDocuments({ role: 'admin' });
      if (adminCount >= 2) {
        return res.status(400).json({ message: 'Maximum number of admins reached' });
      }

      // Validate phone number
      const validPhones = ['+243846422945', '+243833572099'];
      const cleanPhone = phone.replace(/\s+/g, '');
      if (!validPhones.includes(cleanPhone)) {
        return res.status(400).json({ message: 'Invalid phone number for admin creation' });
      }

      role = 'admin';
      phoneNumber = cleanPhone;
    }

    const user = new User({ username, password: hashedPassword, role, phone: phoneNumber });
    await user.save();

    res.status(201).json({ message: 'User created successfully' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/auth/recover-admin', async (req, res) => {
  try {
    const { phone } = req.body;
    const cleanPhone = phone.replace(/\s+/g, '');

    const user = await User.findOne({ role: 'admin', phone: cleanPhone });
    if (!user) return res.status(400).json({ message: 'Admin account not found with this phone number' });

    res.json({ username: user.username, message: 'Admin account found. Please login with your credentials.' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get('/api/auth/verify', verifyToken, async (req, res) => {
  try {
    const user = await User.findById(req.user._id);
    if (!user) return res.status(404).json({ message: 'User not found' });

    res.json({ user: { _id: user._id, username: user.username, role: user.role } });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Profile routes
app.get('/api/users/profile', verifyToken, async (req, res) => {
  try {
    const user = await User.findById(req.user._id);
    if (!user) return res.status(404).json({ message: 'User not found' });

    res.json({ 
      profile: {
        username: user.username,
        fullName: user.fullName || '',
        dateOfBirth: user.dateOfBirth || '',
        phonePreference: user.phonePreference || '',
        role: user.role,
        phone: user.phone || ''
      }
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.put('/api/users/profile', verifyToken, async (req, res) => {
  try {
    const { fullName, dateOfBirth, phonePreference } = req.body;
    
    const user = await User.findByIdAndUpdate(
      req.user._id,
      { fullName, dateOfBirth, phonePreference },
      { new: true }
    );
    
    if (!user) return res.status(404).json({ message: 'User not found' });

    res.json({ 
      message: 'Profile updated successfully',
      profile: {
        username: user.username,
        fullName: user.fullName,
        dateOfBirth: user.dateOfBirth,
        phonePreference: user.phonePreference,
        role: user.role
      }
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Product routes
app.get('/api/products', async (req, res) => {
  try {
    const products = await Product.find();
    res.json(products);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});
app.post('/api/products', verifyToken, async (req, res) => {
  try {
    const product = new Product(req.body);
    const savedProduct = await product.save();
    res.status(201).json(savedProduct);
  } catch (err) {
    res.status(400).json({ message: err.message });
  }
});

app.put('/api/products/:id', verifyToken, async (req, res) => {
  try {
    const product = await Product.findByIdAndUpdate(req.params.id, req.body, { new: true });
    if (!product) return res.status(404).json({ message: 'Product not found' });
    res.json(product);
  } catch (err) {
    res.status(400).json({ message: err.message });
  }
});

app.delete('/api/products/:id', verifyToken, async (req, res) => {
  try {
    const product = await Product.findByIdAndDelete(req.params.id);
    if (!product) return res.status(404).json({ message: 'Product not found' });
    res.json({ message: 'Product deleted' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Special offer routes
app.get('/api/special-offers', async (req, res) => {
  try {
    const offers = await SpecialOffer.find();
    res.json(offers);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/special-offers', verifyToken, async (req, res) => {
  try {
    const offer = new SpecialOffer(req.body);
    const savedOffer = await offer.save();
    res.status(201).json(savedOffer);
  } catch (err) {
    res.status(400).json({ message: err.message });
  }
});

app.put('/api/special-offers/:id', verifyToken, async (req, res) => {
  try {
    const offer = await SpecialOffer.findByIdAndUpdate(req.params.id, req.body, { new: true });
    if (!offer) return res.status(404).json({ message: 'Special offer not found' });
    res.json(offer);
  } catch (err) {
    res.status(400).json({ message: err.message });
  }
});

app.delete('/api/special-offers/:id', verifyToken, async (req, res) => {
  try {
    const offer = await SpecialOffer.findByIdAndDelete(req.params.id);
    if (!offer) return res.status(404).json({ message: 'Special offer not found' });
    res.json({ message: 'Special offer deleted' });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// Create default admin user
const createDefaultUser = async () => {
  try {
    const existingUser = await User.findOne({ username: 'admin' });
    if (!existingUser) {
      const hashedPassword = await bcrypt.hash('admin123', 10);
      const user = new User({ username: 'admin', password: hashedPassword, role: 'admin' });
      await user.save();
      console.log('Default admin user created: username: admin, password: admin123');
    }
  } catch (err) {
    console.error('Error creating default user:', err);
  }
};

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  createDefaultUser();
});
