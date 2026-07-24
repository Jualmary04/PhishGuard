FROM node:18-alpine

WORKDIR /app

COPY package.json .
RUN npm install

COPY . .

EXPOSE 5173

# Run the dev server and expose it on all interfaces
CMD ["npm", "run", "dev"]
