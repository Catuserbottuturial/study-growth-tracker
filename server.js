const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use(express.static('.'));

const MONGODB_URI = process.env.MONGODB_URI;

mongoose.connect(MONGODB_URI)
    .then(() => console.log('✅ MongoDB connected successfully'))
    .catch(err => console.error('❌ MongoDB error:', err.message));

const reportSchema = new mongoose.Schema({
    studentName:    { type: String, required: true },
    rollNumber:     { type: String, required: true },
    studentClass:   { type: String, required: true },
    subject:        { type: String, required: true },
    studyHours:     { type: Number, required: true },
    topicsCovered:  { type: String, required: true },
    confidence:     { type: Number, min: 1, max: 10, required: true },
    difficulty:     { type: Number, min: 1, max: 10, required: true },
    studyMethods:   { type: [String], default: [] },
    feedback:       { type: String, required: true },
    suggestions:    { type: String, default: '' },
    goal:           { type: String, default: '' },
    submittedAt:    { type: Date, default: Date.now }
}, { timestamps: true });

const Report = mongoose.model('Report', reportSchema);

app.get('/api/reports', async (req, res) => {
    try {
        const reports = await Report.find().sort({ submittedAt: -1 });
        res.json({ success: true, reports });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

app.post('/api/reports', async (req, res) => {
    try {
        const report = new Report(req.body);
        await report.save();
        res.status(201).json({ success: true, report });
    } catch (error) {
        res.status(400).json({ success: false, error: error.message });
    }
});

app.get('/api/reports/:id', async (req, res) => {
    try {
        const report = await Report.findById(req.params.id);
        if (!report) return res.status(404).json({ success: false, error: 'Not found' });
        res.json({ success: true, report });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

app.delete('/api/reports/:id', async (req, res) => {
    try {
        await Report.findByIdAndDelete(req.params.id);
        res.json({ success: true, message: 'Deleted' });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

app.listen(PORT, () => {
    console.log(`🚀 Server running at http://localhost:${PORT}`);
});
