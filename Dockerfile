# Specify the base Docker image with Node.js 22
FROM apify/actor-node:22

# Copy package files first for Docker layer caching
COPY package*.json ./

# Install production dependencies cleanly
RUN npm --quiet set progress=false \
    && npm install --omit=dev --omit=optional \
    && echo "Installed NPM packages:" \
    && (npm list --omit=dev --all || true) \
    && echo "Node.js version:" \
    && node --version \
    && echo "NPM version:" \
    && npm --version \
    && rm -rf ~/.npm

# Copy Actor source code and schemas
COPY . ./

# Run the Actor
CMD npm start --silent
