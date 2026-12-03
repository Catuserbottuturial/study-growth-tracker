const { MongoClient, ObjectId } = require('mongodb');

let cachedClient = null;

async function getDb() {
    if (!cachedClient) {
        const client = new MongoClient(process.env.MONGODB_URI);
        await client.connect();
        cachedClient = client;
    }
    return cachedClient.db('studytracker');
}

exports.handler = async (event) => {
    const headers = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS'
    };

    if (event.httpMethod === 'OPTIONS') {
        return { statusCode: 200, headers, body: '' };
    }

    try {
        const db = await getDb();
        const collection = db.collection('reports');

        // GET all reports
        if (event.httpMethod === 'GET') {
            const reports = await collection.find({}).sort({ submittedAt: -1 }).toArray();
            return {
                statusCode: 200,
                headers,
                body: JSON.stringify({ success: true, reports })
            };
        }

        // POST a new report
        if (event.httpMethod === 'POST') {
            const data = JSON.parse(event.body);
            data.submittedAt = data.submittedAt || new Date().toISOString();
            const result = await collection.insertOne(data);
            return {
                statusCode: 201,
                headers,
                body: JSON.stringify({ success: true, report: data, id: result.insertedId })
            };
        }

        return { statusCode: 404, headers, body: JSON.stringify({ error: 'Not found' }) };

    } catch (error) {
        return {
            statusCode: 500,
            headers,
            body: JSON.stringify({ success: false, error: error.message })
        };
    }
};
