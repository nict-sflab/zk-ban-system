const COUNT = 5
const NEW_LINE = '<br>'
const result = []
let startAt


const start = () => {
    startAt = performance.now()
}

const stop = () => {
    const latency = performance.now() - startAt
    result.push(latency)

    if (result.length >= COUNT) show()
}

const show = () => {
    let log = ''
    for (const index in result) {
        log += `${index}: ${result[index].toFixed(2)} ms${NEW_LINE}`
    }

    const sum = result.reduce((acc, cur) => acc + cur, 0)
    const average = sum / result.length

    log += `${average.toFixed(2)} ms${NEW_LINE}`

    resultTag.innerHTML = log
}