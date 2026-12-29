package com.host39.headquarter

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context

/**
 * The periodic job (ADR-013, "Background Execution"): persisted across reboots, needs a network,
 * and runs one cycle on its own thread. The system decides when within each period it runs, and
 * Doze moves runs to its maintenance windows.
 */
class ReportJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        Thread {
            Agent(this).reportNow()
            jobFinished(params, false)
        }.start()
        return true
    }

    // The next period runs anyway; a cycle cut short keeps its sample in the buffer.
    override fun onStopJob(params: JobParameters): Boolean = false

    companion object {
        // Preserve the installed standalone app's persisted job ID.
        private fun id(context: Context): Int =
            if (context.packageName == Agent.STANDALONE) 1 else 0x48510001

        /** Schedules the job every [seconds], at least the platform's 15 minutes, unless it already is. */
        internal fun schedule(context: Context, seconds: Long) {
            val scheduler = context.getSystemService(JobScheduler::class.java)
            val id = id(context)
            val period = maxOf(seconds * 1000, JobInfo.getMinPeriodMillis())
            if (scheduler.getPendingJob(id)?.intervalMillis == period) return
            val job =
                JobInfo.Builder(id, ComponentName(context, ReportJob::class.java))
                    .setPeriodic(period)
                    .setPersisted(true)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .build()
            scheduler.schedule(job)
        }

        internal fun cancel(context: Context) {
            context.getSystemService(JobScheduler::class.java).cancel(id(context))
        }
    }
}
